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
// =============================================================================
// File: crates/nexus-runtime/src/main.rs
// Purpose: CLI entrypoint for `nexus-runtime` providing three subcommands:
//          `run` (direct autoregressive inference), `serve` (OpenAI/Ollama
//          HTTP/SSE server on loopback 127.0.0.1:11436), and `bench` (real
//          measured TTFT, tok/s, active parameter %, KV/SSM footprint, JSON).
// Inputs/Outputs: Reads `.nexus` model paths and CLI flags; writes streamed
//                 generated text or JSON telemetry to stdout.
// Trust Boundaries: Untrusted CLI arguments, prompt strings, and `.nexus` files.
// Security Controls:
//   - NIST SP 800-53 SC-7 (Boundary Protection): Defaults `serve` to loopback
//     `127.0.0.1:11436`.
//   - OWASP ASVS L2 V5.1 (Input Validation): Validates prompt bounds, sampling
//     params, and model paths (`CWE-22`, `CWE-400`).
// Dependencies: `clap`, `tokio`, `serde_json`, `nexus_runtime`.
// =============================================================================

use clap::{Parser, Subcommand};
use nexus_runtime::{
    serve_runtime, ChatMessageInput, GenParams, GpuQ8Options, NexusEngine, ServerConfig,
    DEFAULT_HOST, DEFAULT_MAX_BODY_BYTES, DEFAULT_PORT,
};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "nexus-runtime",
    version = concat!(env!("CARGO_PKG_VERSION"), " (", env!("NEXUS_BUILD_ID"), ")"),
    about = "NEXUS Engine native zero-copy .nexus v1 inference runtime and OpenAI/Ollama HTTP/SSE server"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, clap::Args)]
struct GpuOptions {
    /// Experimental: offload exactly one named Q8_0 tensor, all other operations remain CPU.
    #[arg(long, requires_all = ["gpu_adapter", "gpu_buffer_mb"])]
    gpu_q8_tensor: Option<String>,
    /// Explicit hardware WGPU adapter index from gpu-test (indices may change).
    #[arg(long, requires = "gpu_q8_tensor")]
    gpu_adapter: Option<usize>,
    /// Budget for the selected tensor's GPU buffers in MiB, excluding driver overhead.
    #[arg(long, requires = "gpu_q8_tensor")]
    gpu_buffer_mb: Option<u64>,
}

/// Options of `decide` that ask a second model once about the items the first is unsure about.
/// Everything needs `--escalate-below`; without it `decide` works as before (docs/commands/decide.md).
#[derive(Debug, clap::Args)]
struct EscalateOptions {
    /// Ask a second model once when the first one's confidence is below this value (between 0 and 1).
    #[arg(long, value_name = "T")]
    escalate_below: Option<f64>,
    /// Temperatures fitted with `nxdb escalate fit`; the confidence of both models is read through them.
    #[arg(long, value_name = "FILE", requires = "escalate_below")]
    temps: Option<PathBuf>,
    /// Use the models' own probabilities instead of --temps (small models are often too sure of themselves).
    #[arg(long, requires = "escalate_below", conflicts_with = "temps")]
    raw_confidence: bool,
    /// Name of the first model in the temperatures file and in the output (default: its file name without extension).
    #[arg(long, value_name = "NAME", requires = "escalate_below")]
    model_name: Option<String>,
    /// The second model (a path like MODEL).
    #[arg(long, value_name = "MODEL", requires = "escalate_below")]
    next_model: Option<PathBuf>,
    /// Name of --next-model in the temperatures file and in the output.
    #[arg(long, value_name = "NAME", requires = "next_model")]
    next_model_name: Option<String>,
    /// Instead of --next-model: take the smallest model of this folder that is larger than the first and good enough.
    #[arg(
        long,
        value_name = "DIR",
        requires_all = ["escalate_below", "next_benchmark", "next_min"],
        conflicts_with = "next_model"
    )]
    next_models_dir: Option<PathBuf>,
    /// The benchmark that says how good a model is, for example gsm8k.
    #[arg(long, value_name = "ID", requires = "next_models_dir")]
    next_benchmark: Option<String>,
    /// Worst accepted value on that benchmark, in its own unit (0.75 = 75 %).
    #[arg(
        long,
        value_name = "VALUE",
        requires = "next_models_dir",
        allow_negative_numbers = true
    )]
    next_min: Option<f64>,
    /// Do not count results on fewer items than this (default 100).
    #[arg(long, value_name = "N", requires = "next_models_dir")]
    next_min_items: Option<u32>,
    /// Do not count results older than this many days (default 30).
    #[arg(long, value_name = "DAYS", requires = "next_models_dir")]
    next_max_age_days: Option<u32>,
    /// The lower end of the 95 % interval must reach --next-min, not only the measured value.
    #[arg(long, requires = "next_models_dir")]
    next_confident: bool,
    /// Count only results measured on this hardware text.
    #[arg(long, value_name = "TEXT", requires = "next_models_dir")]
    next_hardware: Option<String>,
    /// Public key (64 hex) that signed this computer's results (default: NEXUS_BENCH_PICK_KEY).
    #[arg(long, value_name = "HEX", requires = "next_models_dir")]
    next_key: Option<String>,
    /// Folder of this computer's signed results, absolute (default: NEXUS_BENCH_PICK_RESULTS).
    #[arg(long, value_name = "DIR", requires = "next_models_dir")]
    next_results: Option<String>,
}

/// Turns the escalation options of `decide` into a plan, or `None` when `--escalate-below` is not given.
///
/// Errors: a missing or contradicting choice, a threshold outside 0..1, a temperatures file that does not verify, a
/// name the temperatures file can't hold, or no key and folder for a choice by score.
///
/// Security: how confidence is read and which model comes next must both be said by the person; nothing is guessed
/// (CWE-636). Names are checked before they are echoed (CWE-117).
fn escalation_plan(
    model: &std::path::Path,
    o: EscalateOptions,
) -> nexus_runtime::Result<Option<nexus_runtime::decide_escalate::Plan>> {
    use nexus_nxdb::escalate as nx;
    use nexus_runtime::bench_pick::{now_secs, settings_from, PickParams};
    use nexus_runtime::decide_escalate::{default_name, ByScore, Next, Plan, Reading};
    let bad = |m: String| nexus_runtime::RuntimeError::InvalidInput(m);
    let Some(threshold) = o.escalate_below else {
        return Ok(None);
    };
    let policy = nx::Policy::new(threshold).map_err(|e| bad(format!("--escalate-below: {e}")))?;
    let reading =
        match (&o.temps, o.raw_confidence) {
            (Some(f), false) => Reading::Stored(nx::Temperatures::load(f).map_err(bad)?),
            (None, true) => Reading::Raw,
            _ => return Err(bad(
                "--escalate-below needs --temps FILE (see `nxdb escalate fit`) or --raw-confidence"
                    .into(),
            )),
        };
    let name_of = |given: Option<String>, path: &std::path::Path, flag: &str| match given {
        Some(n) if nx::valid_model_name(&n) => Ok(n),
        Some(_) => Err(bad(format!("{flag} must be 1..=128 of [A-Za-z0-9._:/-]"))),
        None => default_name(path).ok_or_else(|| {
            bad(format!(
                "give {flag}: the file name can't be used as a name"
            ))
        }),
    };
    let next = match (o.next_model, o.next_models_dir) {
        (Some(path), None) => Next::Named {
            name: name_of(o.next_model_name, &path, "--next-model-name")?,
            path,
        },
        (None, Some(models_dir)) => {
            let env = |k: &str| std::env::var(k).ok();
            let who = settings_from(
                o.next_key.or_else(|| env("NEXUS_BENCH_PICK_KEY")),
                o.next_results.or_else(|| env("NEXUS_BENCH_PICK_RESULTS")),
            )
            .map_err(|code| bad(format!("--next-key and --next-results: {code}")))?
            .ok_or_else(|| {
                bad("choosing by score needs --next-key and --next-results (or NEXUS_BENCH_PICK_KEY and \
                     NEXUS_BENCH_PICK_RESULTS)"
                    .into())
            })?;
            Next::ByScore(ByScore {
                models_dir,
                who,
                ask: PickParams {
                    // clap requires both together with the folder; an empty value is refused by the plan's check.
                    benchmark: o.next_benchmark.unwrap_or_default(),
                    min: o.next_min.unwrap_or(f64::NAN),
                    min_items: o.next_min_items,
                    max_age_days: o.next_max_age_days,
                    confident: Some(o.next_confident),
                    hardware: o.next_hardware,
                },
                signatures: nexus_pq_sign::hybrid::Policy::from_env(),
                now: now_secs(),
            })
        }
        _ => {
            return Err(bad(
                "--escalate-below needs --next-model PATH or --next-models-dir DIR".into(),
            ))
        }
    };
    Ok(Some(Plan {
        name: name_of(o.model_name, model, "--model-name")?,
        model: model.to_path_buf(),
        policy,
        reading,
        next,
    }))
}

fn configure_gpu(engine: NexusEngine, options: GpuOptions) -> nexus_runtime::Result<NexusEngine> {
    match (
        options.gpu_q8_tensor,
        options.gpu_adapter,
        options.gpu_buffer_mb,
    ) {
        (None, None, None) => Ok(engine),
        (Some(tensor), Some(adapter_index), Some(mb)) if mb > 0 => {
            let buffer_budget_bytes = mb.checked_mul(1024 * 1024).ok_or_else(|| {
                nexus_runtime::RuntimeError::InvalidInput("GPU buffer budget overflow".into())
            })?;
            engine.with_gpu_q8(GpuQ8Options {
                tensor,
                adapter_index,
                buffer_budget_bytes,
            })
        }
        _ => Err(nexus_runtime::RuntimeError::InvalidInput(
            "Provide a GPU tensor, adapter and positive buffer budget together".into(),
        )),
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run autoregressive inference on a model: a `.nexus` / `.nxm` file, or directly on a GGUF file, a Hugging Face
    /// safetensors folder, `ollama:<name:tag>` or `lmstudio:<publisher/repo/file>` (no conversion).
    Run {
        /// Model path or `ollama:` / `lmstudio:` reference.
        model: PathBuf,
        /// Input prompt text.
        #[arg(long)]
        prompt: String,
        /// Treat the prompt as a user message and use the model's chat formatting.
        #[arg(long, default_value_t = false)]
        chat: bool,
        /// Maximum new tokens to generate.
        #[arg(long, default_value_t = 32)]
        max_tokens: usize,
        /// Sampling temperature (`0.0` for deterministic greedy argmax).
        #[arg(long, default_value_t = 0.0)]
        temp: f32,
        /// Top-k sampling cutoff.
        #[arg(long, default_value_t = 40)]
        top_k: usize,
        /// Top-p (nucleus) sampling cutoff.
        #[arg(long, default_value_t = 0.9)]
        top_p: f32,
        /// Repetition penalty (`1.0` disables).
        #[arg(long, default_value_t = 1.0)]
        repetition_penalty: f32,
        /// Deterministic sampling seed.
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Additional stop string; repeat for multiple strings (also works with older models).
        #[arg(long = "stop")]
        stops: Vec<String>,
        /// Memory in MiB that the layer plan counts with. A planning value: it does not limit what the process uses.
        #[arg(long)]
        ram_budget_mb: Option<u64>,
        #[command(flatten)]
        gpu: GpuOptions,
        /// Include sensitive prompt token IDs in JSON output (opt-in diagnostics).
        #[arg(long, requires = "json")]
        include_prompt_token_ids: bool,
        /// Output full generation result and telemetry as JSON.
        #[arg(long, default_value_t = false)]
        json: bool,
        /// PNG or JPEG picture to show the model with the prompt (repeatable, at most 8, each file at most 32 MiB;
        /// implies --chat). Needs a model that was converted or loaded with its vision encoder: Gemma 3, SmolVLM
        /// (Idefics3), Qwen2-VL, Qwen2.5-VL, Qwen3-VL, Pixtral or Ministral 3. Not together with --audio.
        #[arg(long = "image")]
        images: Vec<PathBuf>,
        /// WAV audio clip to play to the model with the prompt (repeatable, at most 4, each at most 120 s and
        /// 64 MiB; implies --chat). Needs a model loaded with its audio encoder: Voxtral, Qwen2-Audio or Gemma 3n
        /// (Gemma 3n takes at most 30 s per clip). The sound is resampled to 16 kHz mono. Not together with --image.
        #[arg(long = "audio")]
        audios: Vec<PathBuf>,
        /// Signed `.nxu` LoRA update to apply on top of the model (verified against this exact model file first:
        /// signature, validity window, base digest, targets, shapes, values and norm cap).
        #[arg(long)]
        adapter: Option<PathBuf>,
    },

    /// Train a LoRA adapter natively on a `.nexus` model and write it as a signed `.nxu` update.
    TrainLora {
        /// Path to the `.nexus` base model (Llama / Mistral / Qwen 2 / Qwen 3 / Granite dense, DeepSeek-V2 / V3).
        model: PathBuf,
        /// JSONL training data: one `{"prompt": "...", "answer": "..."}` object per line.
        #[arg(long)]
        data: PathBuf,
        /// Optional held-out JSONL file (same format): its loss is reported before and after training.
        #[arg(long)]
        eval: Option<PathBuf>,
        /// Output `.nxu` file (must not exist).
        #[arg(long)]
        out: PathBuf,
        /// Adapter rank (1..=64). Default 8, or the tuner's choice with `--lr auto`.
        #[arg(long)]
        rank: Option<usize>,
        /// LoRA alpha (the update is alpha / rank * B A). Default 16, or the tuner's choice with `--lr auto`.
        #[arg(long)]
        alpha: Option<f32>,
        /// AdamW learning rate, or `auto`: the per-model tuner picks the rate (and the rank and alpha unless given)
        /// from this base model's earlier runs, and records this run's result for the next one.
        #[arg(long, default_value = "1e-3")]
        lr: String,
        /// Tuning profile file for `--lr auto`. Default: `<config>/nexus/lora-tune/<base sha256>.json`.
        #[arg(long)]
        tune_profile: Option<PathBuf>,
        /// Optimiser steps.
        #[arg(long, default_value_t = 100)]
        steps: usize,
        /// Examples per step (taken in file order, wrapping around).
        #[arg(long, default_value_t = 4)]
        batch: usize,
        /// Projections to adapt (repeatable): q_proj k_proj v_proj o_proj gate_proj up_proj down_proj; DeepSeek also
        /// q_a_proj q_b_proj kv_a_proj_with_mqa kv_b_proj shared.gate_proj shared.up_proj shared.down_proj. Default all
        /// the model has (routed experts are never adapted).
        #[arg(long = "role")]
        roles: Vec<String>,
        /// Seed of the adapter initialisation.
        #[arg(long, default_value_t = 1)]
        seed: u64,
        /// Signing key file (PKCS#8 Ed25519; created with owner-only permissions if missing). Default:
        /// `NEXUS_UPDATE_KEY`, else the per-user update-signing key.
        #[arg(long)]
        key: Option<PathBuf>,
        /// Validity of the signed update, in hours (1..=720).
        #[arg(long, default_value_t = 168)]
        lifetime_hours: i64,
        /// Slice-swept training: hold one layer of the base in memory at a time instead of all of them.
        /// Same gradients, slower; lets a base far larger than RAM train.
        #[arg(long, default_value_t = false)]
        sweep: bool,
        /// Memory budget for the base weights in MiB: sweep automatically when the resident base would not fit, and
        /// refuse when even one swept layer plus the LM head would not.
        #[arg(long)]
        max_resident_mb: Option<u64>,
        /// Number format of the signed adapter: bf16 (default: half the size of f32, compresses better), f16 or f32.
        #[arg(long, default_value = "bf16", value_parser = ["bf16", "f16", "f32"])]
        export_dtype: String,
        /// Train with differential privacy (DP-SGD, Poisson-sampled batches, per-example clipping): the Gaussian
        /// noise multiplier (0.3-20; 1.0 is a common start). The signed update then claims the accountant's epsilon.
        /// Off when not given. Not combinable with `--lr auto`.
        #[arg(long)]
        dp_noise: Option<f64>,
        /// DP per-example clip norm (with --dp-noise; above 0, at most 100).
        #[arg(long, default_value_t = 1.0)]
        dp_clip: f64,
        /// DP target delta (with --dp-noise; at most 0.001, keep it below 1 / rows).
        #[arg(long, default_value_t = 1e-5)]
        dp_delta: f64,
        /// Privacy budget for the training data (with --dp-noise): epsilon of all DP runs on the same data file
        /// (matched by content hash) together; a run that would pass it is refused before training (0.1-100).
        #[arg(long, default_value_t = 8.0)]
        dp_max_epsilon: f64,
        /// Folder of the privacy ledgers (default: `dp-ledger` next to the growth limits file).
        #[arg(long)]
        dp_ledger: Option<PathBuf>,
        /// Also write a signed replay receipt here (must not exist): the data hash and every training setting, signed
        /// with the update's key, so `update replay --receipt` needs only the data. Not with --dp-noise.
        #[arg(long)]
        receipt: Option<PathBuf>,
    },

    /// Distil a stronger model into a smaller one: the teacher prepares lessons, the student trains a LoRA adapter, and
    /// a signed `.nxu` is written only when the student got better on held-out rows. CPU only.
    Distil {
        /// The model that learns (`.nexus` or GGUF).
        #[arg(long)]
        student: PathBuf,
        /// The model that teaches. Check its licence with `nexus-distil pairs` first.
        #[arg(long)]
        teacher: PathBuf,
        /// JSONL training rows `{"prompt", "answer"?}`; a teacher answer that disagrees with `answer` is left out.
        #[arg(long)]
        train: PathBuf,
        /// JSONL rows `{"prompt", "answer"}` the student never trains on (at most 2,000).
        #[arg(long)]
        heldout: PathBuf,
        /// JSONL benchmark items; training rows that repeat one are removed. Needed for a network plan.
        #[arg(long)]
        benchmark: Option<PathBuf>,
        /// Signed adapter to write (must not exist).
        #[arg(long)]
        out: PathBuf,
        /// Run report to write (JSON, must not exist), the input of `nexus-distil result`.
        #[arg(long)]
        report: PathBuf,
        /// `auto` uses the teacher's word probabilities (`logits`) when both models share a vocabulary, else its
        /// written `answers`.
        #[arg(long, default_value = "auto", value_parser = ["auto", "logits", "answers"])]
        mode: String,
        /// Whose text the student learns from: the `teacher`'s own answers, or the rows' `reference` answers weighted
        /// by the teacher's word probabilities (logits mode only, much faster).
        #[arg(long, default_value = "teacher", value_parser = ["teacher", "reference"])]
        text: String,
        /// Optimiser steps.
        #[arg(long, default_value_t = 100)]
        steps: usize,
        /// Rows per step in answers mode (logits mode takes one).
        #[arg(long, default_value_t = 1)]
        batch: usize,
        /// Adapter rank (1..=64).
        #[arg(long, default_value_t = 8)]
        rank: usize,
        /// LoRA alpha.
        #[arg(long, default_value_t = 16.0)]
        alpha: f32,
        /// AdamW learning rate.
        #[arg(long, default_value_t = 2e-4)]
        lr: f64,
        /// Seed of the adapter initialisation.
        #[arg(long, default_value_t = 1)]
        seed: u64,
        /// Teacher probabilities kept per position in logits mode (1..=1024).
        #[arg(long, default_value_t = 64)]
        top_k: usize,
        /// Longest lesson in tokens, prompt included (at most 1024); longer rows are skipped.
        #[arg(long, default_value_t = 512)]
        max_seq: usize,
        /// Longest answer in tokens.
        #[arg(long, default_value_t = 384)]
        max_new: usize,
        /// Held-out rows the student answers before and after training; 0 checks the loss only. The rows are
        /// compared one by one; `nexus-distil answer-rows` says how many rows a gain of a given size needs.
        #[arg(long, default_value_t = 0)]
        check_answers: usize,
        /// Signing key file; same default as `train-lora`.
        #[arg(long)]
        key: Option<PathBuf>,
        /// Validity of the signed adapter in hours (1..=720).
        #[arg(long, default_value_t = 168)]
        lifetime_hours: i64,
        /// Memory budget for the student's weights in MiB. Default: three quarters of the free memory.
        #[arg(long)]
        max_resident_mb: Option<u64>,
    },

    /// One autonomous distillation step: read signed scores, pick the lesson worth most, train, keep or drop, sign the
    /// result. Off unless the configuration says `suggest` or `local`; see docs/commands/distil-auto.md.
    DistilAuto {
        /// Configuration file (JSON).
        #[arg(long)]
        config: PathBuf,
        /// Repeat the step with this pause (5..=1440). Without it one step runs.
        #[arg(long, value_parser = clap::value_parser!(u64).range(5..=1440))]
        every_minutes: Option<u64>,
        /// Growth limits policy file (default: NEXUS_GROWTH_LIMITS or the per-user growth-limits.json).
        #[arg(long)]
        growth_limits: Option<PathBuf>,
    },

    /// Train LoRA adapters for other people on this machine: claim signed jobs from an inbox folder, train them when
    /// their sealed data arrives, and put signed results into an outbox folder. Off unless the configuration says
    /// `trusted` or `open`; see docs/commands/lora-provider.md.
    LoraProvider {
        /// Configuration file (JSON).
        #[arg(long)]
        config: PathBuf,
        /// Repeat the step with this pause (1..=1440). Without it one step runs.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=1440))]
        every_minutes: Option<u64>,
        /// Growth limits policy file (default: NEXUS_GROWTH_LIMITS or the per-user growth-limits.json).
        #[arg(long)]
        growth_limits: Option<PathBuf>,
    },

    /// Check an adapter that a provider trained for you: measure it on rows the provider never saw, sign the verdict
    /// and copy it to `--out` only when it helps; see docs/commands/lora-accept.md.
    LoraAccept {
        /// Your signed job record (LEDGER/<job cid>.json).
        #[arg(long)]
        job: PathBuf,
        /// Folder the provider sent back.
        #[arg(long)]
        from: PathBuf,
        /// Your copy of the base model.
        #[arg(long)]
        model: PathBuf,
        /// The training data you sent.
        #[arg(long)]
        data: PathBuf,
        /// JSONL rows {"prompt","answer"} that were not in that data.
        #[arg(long)]
        heldout: PathBuf,
        /// Your ledger folder.
        #[arg(long)]
        ledger: PathBuf,
        /// Folder of your ledger key.
        #[arg(long)]
        key_dir: PathBuf,
        /// New file for the accepted adapter (.nxu).
        #[arg(long)]
        out: PathBuf,
        /// Held-out rows answered with and without the adapter; 0 checks the loss only.
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u32).range(0..=2000))]
        check_answers: u32,
        /// Longest answer in tokens.
        #[arg(long, default_value_t = 384, value_parser = clap::value_parser!(u32).range(1..=1024))]
        max_new: u32,
        /// Memory for the model weights in MiB; above it one layer is held at a time.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=16_777_216))]
        max_resident_mb: Option<u64>,
        /// Also sign the verdict with ML-DSA-65.
        #[arg(long)]
        pq: bool,
    },

    /// Compare the adapters that two providers trained for the same job and sign whether they agree. The second
    /// job comes from `nexus-distil repeat`; see docs/commands/lora-compare.md.
    LoraCompare {
        /// Record id of the accepted result that is checked.
        #[arg(long)]
        first: String,
        /// The adapter (.nxu) that this result names.
        #[arg(long)]
        first_adapter: PathBuf,
        /// Record id of the other provider's accepted result.
        #[arg(long)]
        second: String,
        /// The adapter (.nxu) that the other result names.
        #[arg(long)]
        second_adapter: PathBuf,
        /// Your ledger folder.
        #[arg(long)]
        ledger: PathBuf,
        /// Folder of your ledger key.
        #[arg(long)]
        key_dir: PathBuf,
        /// Also sign the comparison with ML-DSA-65.
        #[arg(long)]
        pq: bool,
    },

    /// Start the OpenAI/Ollama-compatible HTTP/SSE inference server.
    Serve {
        /// Directory containing `.nexus` model files.
        #[arg(long, default_value = "./models")]
        models_dir: PathBuf,
        /// Host IP address to bind (default loopback 127.0.0.1, NIST SC-7).
        #[arg(long, default_value = DEFAULT_HOST)]
        host: String,
        /// TCP port to listen on.
        #[arg(long, default_value_t = DEFAULT_PORT)]
        port: u16,
        /// Memory in MiB that the layer plan counts with. A planning value: it does not limit what the process uses.
        #[arg(long)]
        ram_budget_mb: Option<u64>,
        /// Optional profile. `p2p-ai` makes the runtime a P2P-AI node backend: token required, only the node's
        /// routes, limits; it also allows a non-loopback --host.
        #[arg(long, env = "NEXUS_PROFILE", value_parser = ["p2p-ai"])]
        profile: Option<String>,
        /// Owner-local P2P-AI control routes (`/v1/nexus/p2p/control/*`: options list, setup arguments, join-file
        /// check). Off by default (or NEXUS_P2P_CONTROL=1); never on with --profile p2p-ai.
        #[arg(long, default_value_t = false)]
        enable_p2p_control: bool,
        /// File holding the P2P-AI bearer token (at least 32 bytes); required with --profile p2p-ai.
        #[arg(long, env = "NEXUS_P2P_TOKEN_FILE")]
        p2p_token_file: Option<PathBuf>,
        /// P2P-AI profile: largest request body in bytes (1 KiB to 64 MiB).
        #[arg(long, env = "NEXUS_P2P_MAX_BODY_BYTES", default_value_t = 4 * 1024 * 1024,
              value_parser = clap::value_parser!(u64).range(1024..=64 * 1024 * 1024))]
        p2p_max_body_bytes: u64,
        /// P2P-AI profile: largest max_tokens / num_predict a request may ask for (1 to 131072).
        #[arg(long, env = "NEXUS_P2P_MAX_TOKENS", default_value_t = 4096,
              value_parser = clap::value_parser!(u64).range(1..=131_072))]
        p2p_max_tokens: u64,
        /// P2P-AI profile: requests served at once (1 to 256); one more gets HTTP 503.
        #[arg(long, env = "NEXUS_P2P_MAX_CONCURRENT", default_value_t = 8,
              value_parser = clap::value_parser!(u64).range(1..=256))]
        p2p_max_concurrent: u64,
        /// Serve up to N chats at once through the continuous-batching scheduler (one shared weight pass per
        /// step; 1 to 64). Overrides NEXUS_BATCHING / NEXUS_BATCH_MAX_RUNNING. Without it, batching follows those
        /// variables (off by default). See docs/features/rubiks-cube-runtime.md.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=64))]
        max_sessions: Option<u64>,
        /// Zero-retention ephemeral mode. Only inference and status routes are served
        /// (everything else gets 403), and every response carries `X-Nexus-Ephemeral: zero-retention`.
        /// The runtime keeps no prompt or answer after a request: the prompt cache stays off in memory and on disk
        /// whatever the NEXUS_PREFIX_* variables say, and a request that asks to keep its session is answered, but
        /// nothing is kept.
        /// Same as NEXUS_EPHEMERAL_ZERO_RETENTION=1. See docs/features/nexus-runtime.md.
        #[arg(long, default_value_t = false)]
        ephemeral_zero_retention: bool,
        /// Threads that one answer's calculation shares (1 to 256; more than 64 counts as 64). Overrides
        /// NEXUS_MATVEC_THREADS and NEXUS_ECO; without it they decide, else the CPU count, at most 8. Chats served
        /// at the same time share one pool of this size. See docs/features/serving-runtime.md.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=256))]
        cpu_threads: Option<u64>,
        /// Public key (64 hex) that signed this computer's benchmark results, for `GET /v1/nexus/bench/pick`. Overrides
        /// NEXUS_BENCH_PICK_KEY. See docs/features/network-benchmark-scoring.md.
        #[arg(long)]
        bench_pick_key: Option<String>,
        /// Folder of this computer's signed benchmark results, as a full path. Overrides NEXUS_BENCH_PICK_RESULTS.
        #[arg(long)]
        bench_pick_results: Option<String>,
        /// Allow packages with training or test data (kind `dataset`) in community sharing. The same as
        /// NEXUS_SHARE_DATASETS=on. See docs/features/community-sharing-hub.md.
        #[arg(long, default_value_t = false)]
        share_datasets: bool,
    },

    /// Grow a GGUF model's parameter count (depth up-scaling, FFN widening or
    /// MoE up-cycling) from a JSON plan, optionally into an existing `.nxm`.
    /// See docs/commands/grow.md.
    Grow {
        /// JSON grow plan (see docs/commands/grow.md for the schema).
        #[arg(long)]
        plan: PathBuf,
        /// Absolute output `.gguf` path; must not exist yet.
        #[arg(long)]
        out: PathBuf,
        /// Disk cap for the output in GiB (refused before writing if larger).
        #[arg(long, default_value_t = 2048)]
        max_output_gib: u64,
        /// Component store for `nxm:` sources and `--into` (required with either).
        #[arg(long)]
        store: Option<PathBuf>,
        /// Approved root for linked components, ALIAS=DIR; repeatable.
        #[arg(long = "root")]
        roots: Vec<String>,
        /// `.nxm` v2.1 composite to add the grown model to as a linked component
        /// (created when it does not exist yet).
        #[arg(long)]
        into: Option<PathBuf>,
        /// Component id for `--into` (a-z 0-9 . _ -).
        #[arg(long, default_value = "grown")]
        component_id: String,
        /// With `--into`: replace this component instead of adding a new one.
        #[arg(long)]
        replace: Option<String>,
        /// Growth limits policy file (default: NEXUS_GROWTH_LIMITS or the
        /// per-user growth-limits.json; see docs/configuration/growth-limits.md).
        #[arg(long)]
        growth_limits: Option<PathBuf>,
        /// Parameter cap for this grow, in billions (overrides the policy; 0 = no cap).
        #[arg(long)]
        max_params_b: Option<f64>,
        /// Storage cap for the grown model (and the --into .nxm), in GiB
        /// (overrides the policy; 0 = no cap).
        #[arg(long)]
        max_storage_gib: Option<f64>,
        /// Free space to keep on the output drive, in GiB (overrides the policy; 0 = off).
        #[arg(long)]
        min_free_gib: Option<f64>,
    },

    /// Make an uncensored (abliterated) variant of a model you have: finds the refusal direction, removes it, and
    /// measures refusals and quality before and after. The original is only read.
    /// See docs/commands/uncensor.md.
    #[command(alias = "abliterate")]
    Uncensor {
        /// Model file or folder, `ollama:<name>`, `lmstudio:<id>`, or a name in the models folder.
        model: String,
        /// Folder of your models; the new model is written here unless --out-dir is given.
        #[arg(long, default_value = "./models")]
        models_dir: PathBuf,
        /// Existing folder for the new model.
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Name of the new model without extension (default: `<model>-uncensored`).
        #[arg(long)]
        name: Option<String>,
        /// Format of the new model; `same` keeps the source's format where it can be written.
        #[arg(long, default_value = "same", value_parser = ["same", "gguf", "safetensors", "nexus", "nxm", "dbrt"])]
        format: String,
        /// Own prompt set (JSON with id, sensitive, plain); see docs/files/uncensor-prompts.md.
        #[arg(long)]
        prompts: Option<PathBuf>,
        /// Highest allowed mean KL divergence from the original on plain questions (0 to 2).
        #[arg(long, default_value_t = 0.25)]
        max_kl: f64,
        /// Measure only, write nothing.
        #[arg(long)]
        dry_run: bool,
        /// Print the whole report as JSON.
        #[arg(long)]
        json: bool,
    },

    /// NXDB-96: check a model the database built from other models (`nxdb lineage merge` / `grow`) before it is
    /// used: mean held-out loss of the composed model and of every source, and a "does it stop" check. The results
    /// are written into the model's lineage as NXDB-73 evidence and printed as JSON. Exit code 4 when the composed
    /// model is worse than its best source or falls into a repeat loop. See docs/commands/merge-probe.md.
    MergeProbe {
        /// The composed model folder (the one that holds `lineage.nxdbp`).
        #[arg(long)]
        composed: PathBuf,
        /// A source model folder; give it once for every source of the merge, in the order the lineage names them.
        #[arg(long = "source")]
        sources: Vec<PathBuf>,
        /// JSON file with the held-out text as token ids: `{"held_out": [[1,2,3], ...], "stop_prompt": [1,2]}`.
        #[arg(long)]
        held_out: PathBuf,
        /// How many tokens the stop check may generate before the model counts as not stopping.
        #[arg(long, default_value_t = 64)]
        max_stop_tokens: usize,
        /// NXDB-78: the content id of the distillation record (`nexus-distil`) whose training made this model, when
        /// there was one. It is written into every evidence record, so an auditor can walk from the model to the
        /// signed record of the data and the gate. One word, at most 128 characters.
        #[arg(long)]
        distillation_id: Option<String>,
    },

    /// Detect the licence of a model file, a model folder, a `.nxm` composite
    /// or (with --project) a software project. Prints JSON: one registry
    /// licence id or `unknown`, the evidence and any conflict.
    /// See docs/commands/licence-detect.md.
    LicenceDetect {
        /// Model file, model folder, `.nxm` composite or project folder.
        path: PathBuf,
        /// Treat PATH as a software project (LICENSE, package.json, Cargo.toml, pyproject.toml).
        #[arg(long)]
        project: bool,
    },

    /// Show which components of a `.nxm` composite a licence set allows the
    /// runtime to load. Read-only.
    /// See docs/commands/licence-pool.md.
    LicencePool {
        /// The `.nxm` composite.
        container: PathBuf,
        /// An accepted licence id (repeat, or comma-separate). Registry or SPDX ids.
        #[arg(long = "accept", value_delimiter = ',')]
        accept: Vec<String>,
        /// Allow components whose licence is unknown (explicit exception).
        #[arg(long)]
        allow_unknown: bool,
        /// A use this run needs: train, redistribute, copy-outputs (repeatable).
        #[arg(long = "use", value_delimiter = ',')]
        uses: Vec<String>,
    },

    /// Show or change the growth limits policy: the most parameters and disk
    /// bytes a grown model may reach, and the free space to keep. Used by
    /// `grow`, the runtime server's live-growth routes and training jobs.
    /// See docs/commands/growth-limits.md.
    GrowthLimits {
        /// Policy file (default: NEXUS_GROWTH_LIMITS or the per-user growth-limits.json).
        #[arg(long)]
        file: Option<PathBuf>,
        /// Set the parameter cap, in billions (0 = no cap).
        #[arg(long)]
        set_max_params_b: Option<f64>,
        /// Set the storage cap, in GiB (0 = no cap).
        #[arg(long)]
        set_max_storage_gib: Option<f64>,
        /// Set the free space to keep, in GiB (0 = off).
        #[arg(long)]
        set_min_free_gib: Option<f64>,
        /// Reset the file to the defaults (no caps, keep 10 GiB free).
        #[arg(long)]
        reset: bool,
    },

    /// Answer a question over a text file with a native model, sweeping the file's slices in cycles:
    /// full, a fixed number of cycles, until answered (early stop on an answer whose quote is found verbatim
    /// in a shown slice), or incremental (one cycle per call, resume with --state). Prints a JSON report.
    /// Options not given fall back to the retrieval settings file, then the model's own defaults.
    /// See docs/commands/sweep.md.
    Sweep {
        /// Native model (.nexus or compiled .nxm).
        #[arg(long)]
        model: PathBuf,
        /// The question.
        #[arg(long)]
        question: String,
        /// Text file to sweep (UTF-8; cut into slices of --slice-chars characters).
        #[arg(long, conflicts_with_all = ["slices_json", "folder"])]
        file: Option<PathBuf>,
        /// Codebase folder to sweep, one slice per top-level definition (ids `path:line`). Symbolic links
        /// are never followed; build and dependency folders are skipped.
        #[arg(long, conflicts_with = "slices_json")]
        folder: Option<PathBuf>,
        /// Opt-in extras JSON file (docs/features/sweep-modes.md §8): policy, auto, expand, embedding_model (a
        /// model file path here), two_level, votes, min_confidence, parallel (shards run on this model).
        #[arg(long)]
        extras: Option<PathBuf>,
        /// JSON file holding pre-cut slices: [{"id": "...", "text": "..."}].
        #[arg(long)]
        slices_json: Option<PathBuf>,
        /// Slice size in characters for --file and --folder (200..=16000). Default: 1500; for a --file that would then
        /// make more than 4096 slices, as much more as it needs.
        #[arg(long)]
        slice_chars: Option<usize>,
        /// full | cycles | until-answered | incremental.
        #[arg(long)]
        mode: Option<String>,
        /// sequential | ranked | stratified | random | hotspot | antithetic.
        #[arg(long)]
        order: Option<String>,
        /// fixed | doubling.
        #[arg(long)]
        schedule: Option<String>,
        /// Slices per cycle (1..=64).
        #[arg(long)]
        slices_per_cycle: Option<usize>,
        /// Cycles for --mode cycles (1..=256).
        #[arg(long)]
        cycles: Option<usize>,
        /// Upper bound on cycles (1..=256).
        #[arg(long)]
        max_cycles: Option<usize>,
        /// New tokens per cycle (16..=1024).
        #[arg(long)]
        max_new_tokens: Option<usize>,
        /// Re-ask with only the evidence slice before accepting an answer.
        #[arg(long)]
        confirm: bool,
        /// Do not carry NOTE: lines between cycles.
        #[arg(long)]
        no_notes: bool,
        /// Keep the model's memory of earlier slices, so each cycle reads only the new ones (replaces notes).
        #[arg(long)]
        carry_state: bool,
        /// Prompt-token cap per cycle (256..=1048576).
        #[arg(long)]
        max_prompt_tokens: Option<usize>,
        /// Saved state (the `state` object of an earlier report) to continue from.
        #[arg(long)]
        state: Option<PathBuf>,
        /// Write the next state here (new file).
        #[arg(long)]
        state_out: Option<PathBuf>,
        /// Retrieval settings file (default: NEXUS_RETRIEVAL_SETTINGS_FILE or the per-user file).
        #[arg(long)]
        settings: Option<PathBuf>,
        /// Ignore the runtime settings file.
        #[arg(long)]
        no_settings: bool,
    },

    /// Show, set or clear a model's own retrieval defaults (the `retrieval` block of a .nexus manifest).
    /// Setting writes a new file (--out); the payload is copied unchanged and re-verified.
    /// See docs/commands/retrieval-defaults.md.
    RetrievalDefaults {
        /// Model file (.nexus v1).
        #[arg(long)]
        model: PathBuf,
        /// JSON file with the profile to store (fields as in docs/configuration/retrieval-settings.md).
        #[arg(long, conflicts_with = "clear")]
        set: Option<PathBuf>,
        /// Remove the model's retrieval defaults.
        #[arg(long)]
        clear: bool,
        /// Output file for --set / --clear (must not exist).
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Show or change the runtime retrieval settings file (machine-wide sweep defaults).
    /// See docs/configuration/retrieval-settings.md.
    RetrievalSettings {
        /// Settings file (default: NEXUS_RETRIEVAL_SETTINGS_FILE or the per-user file).
        #[arg(long)]
        file: Option<PathBuf>,
        /// JSON file with the full settings to save ({"profile": {...}, "allow_model_defaults": true}).
        #[arg(long, conflicts_with = "reset")]
        set: Option<PathBuf>,
        /// Reset to defaults.
        #[arg(long)]
        reset: bool,
    },

    /// Scan GGUF files and list which can be grown together, and how many
    /// experts reach a target size. Reads headers only.
    GrowScan {
        /// GGUF files or folders (folders are searched four levels deep, enough for LM Studio publisher/repo folders and Ollama blobs).
        paths: Vec<PathBuf>,
        /// Target size in billions of parameters (0 = none).
        #[arg(long, default_value_t = 600.0)]
        target_b: f64,
        /// Also scan the Ollama models folder (OLLAMA_MODELS or the default);
        /// cloud-only and missing-weight entries are listed as skipped.
        #[arg(long)]
        ollama: bool,
        /// Also scan the LM Studio models folder (LMSTUDIO_MODELS or the default).
        #[arg(long)]
        lmstudio: bool,
    },

    /// Sign, verify or inspect `.nxu` model updates: signed, data-only LoRA
    /// deltas for one exact base model. Offline only; nothing
    /// here uses the network. See docs/commands/update.md.
    Update {
        #[command(subcommand)]
        action: UpdateAction,
    },

    /// Neuro-Synaptic `.nxn` profiles: measure a model and write a signed profile of safe gate levels,
    /// or verify and show one. A profile only suggests a level; the gate stays off. See docs/commands/nxn.md.
    Nxn {
        #[command(subcommand)]
        action: NxnAction,
    },

    /// Fourth mode live telemetry: `tail` prints the shared telemetry bus of a running `nexus-runtime serve`
    /// (the CLI twin of the desktop Runtime -> Live telemetry tab). See docs/commands/telemetry-tail.md.
    Telemetry {
        #[command(subcommand)]
        action: TelemetryAction,
    },

    /// Elastic precision: build or verify the on-disk 2-bit expert sidecar that cold routed experts read
    /// from (`NEXUS_NNS_ELASTIC_SIDECAR`). See docs/commands/elastic.md.
    Elastic {
        #[command(subcommand)]
        action: ElasticAction,
    },

    /// Stored adapter generations of the models `serve` can load, in any format: add a
    /// verified `.nxu`, enable one (`serve` applies it whenever the model
    /// loads), disable, delete, trace the provenance chain. The model file is
    /// never written. See docs/commands/generations.md.
    Generations {
        /// Models folder (the same one `serve --models-dir` uses).
        #[arg(long, default_value = "./models", global = true)]
        models_dir: PathBuf,
        #[command(subcommand)]
        action: GenerationsAction,
    },

    /// Network training: which models receive, check and merge
    /// training updates from the peer swarm, and whether they share. Off by
    /// default; the swarm's own `share_nxu` switch and consent also apply.
    /// See docs/commands/network-training.md.
    NetworkTraining {
        /// Policy file (default: NEXUS_NETWORK_TRAINING or network-training.json next to the growth limits file).
        #[arg(long, global = true)]
        policy: Option<PathBuf>,
        /// Models folder, for the inbox counters (the same one `serve --models-dir` uses).
        #[arg(long, default_value = "./models", global = true)]
        models_dir: PathBuf,
        #[command(subcommand)]
        action: NetworkTrainingAction,
    },

    /// Passive (background) training: per-model, off by default, under the
    /// growth limits; kept adapters become signed `.nxu` generations.
    /// See docs/commands/passive.md.
    Passive {
        /// Policy file (default: NEXUS_PASSIVE_TRAINING or the per-user passive-training.json).
        #[arg(long, global = true)]
        policy: Option<PathBuf>,
        /// State folder (default: passive-training/ next to the policy file).
        #[arg(long, global = true)]
        state: Option<PathBuf>,
        #[command(subcommand)]
        action: PassiveAction,
    },

    /// NEXUS peer swarm: settings, one-time consent, kill switch, trusted peers, STUN list and node identity.
    /// Off by default. See docs/commands/swarm.md.
    Swarm {
        /// Settings file (default: NEXUS_SWARM_SETTINGS or the per-user swarm.json).
        #[arg(long, global = true)]
        settings: Option<PathBuf>,
        #[command(subcommand)]
        action: SwarmAction,
    },

    /// Collect the redacted public diagnostics reports NEXUS nodes share on the swarm (`share_diag`), with
    /// hard caps, into a new folder: one `<sha256>.json` per valid report, `summary.json`, `collect-log.json`.
    /// Joins the swarm with a throw-away identity, shares nothing of its own. See docs/commands/diag-collect.md.
    DiagCollect {
        /// Output folder; must not exist yet or be empty.
        #[arg(long)]
        out: PathBuf,
        /// How long to collect, seconds (1..=3600).
        #[arg(long, default_value_t = 120)]
        seconds: u64,
        /// Most report files kept (1..=100000).
        #[arg(long, default_value_t = 1000)]
        max_files: usize,
        /// Most bytes of report files kept (1..=1073741824).
        #[arg(long, default_value_t = 64 << 20)]
        max_bytes: u64,
        /// Most reports kept from one node (1..=64).
        #[arg(long, default_value_t = 4)]
        max_per_node: usize,
        /// Swarm settings file whose STUN, rendezvous and relay lists to use (default: the per-user swarm.json;
        /// its switches are NOT used: the collector only collects).
        #[arg(long)]
        settings: Option<PathBuf>,
        /// Listen for LAN adverts on this UDP port instead of the default one (for labs).
        #[arg(long)]
        lan_port: Option<u16>,
    },

    /// P2P-AI split-model stage worker (tail) or head over mutual TLS. Same flags as the C++
    /// p2p_stage_worker / p2p_stage_head. See docs/commands/stage.md.
    Stage {
        /// `worker ...`, `head ...` or `print-public-key SEED`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Plan row shards of one v1 tensor (advisory only; does not run inference).
    ShardPlan {
        /// Path to a compiled `.nexus` v1 model.
        model: PathBuf,
        /// Canonical name of a 2D tensor.
        #[arg(long)]
        tensor: String,
        /// Exact number of nonempty row shards, at most 4096.
        #[arg(long)]
        shards: usize,
        /// Maximum shards per planned batch; not an enforced memory limit.
        #[arg(long)]
        max_active: usize,
    },

    /// Enumerate adapters and run a strict tiny GPU kernel parity test (not model inference). Running it is the opt-in
    /// to put two tiny bounded kernels on every hardware GPU, including one that may drive the screen.
    GpuTest,

    /// Compare Q8 model-tensor row shards on selected GPUs against CPU (not model inference).
    GpuQ8ModelTest {
        /// Existing .nexus file, opened read-only.
        model: PathBuf,
        /// Canonical name of a two-dimensional Q8_0 tensor.
        #[arg(long)]
        tensor: String,
        /// WGPU adapter index in this invocation; repeat for each shard.
        #[arg(long, required = true)]
        adapter: Vec<usize>,
        /// Initial tensor rows to check (1-1024 and at least one per adapter).
        #[arg(long, default_value_t = 64)]
        rows: usize,
        /// Number of GPU matvecs per shard (1-100); repeats reuse device and weights.
        #[arg(long, default_value_t = 1)]
        iterations: usize,
    },

    /// Benchmark genuine TTFT, throughput (tok/s), active parameter ratio, and memory state.
    Bench {
        /// Path to the compiled `.nexus` model file.
        model: PathBuf,
        /// Number of tokens to generate during benchmark.
        #[arg(long, default_value_t = 32)]
        tokens: usize,
        /// Prompt text for prefill + generation.
        #[arg(long, default_value = "NEXUS engine benchmark")]
        prompt: String,
        /// Memory in MiB that the layer plan counts with. A planning value: it does not limit what the process uses.
        #[arg(long)]
        ram_budget_mb: Option<u64>,
        #[command(flatten)]
        gpu: GpuOptions,
        /// Deterministic sampling seed.
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Emit machine-readable JSON benchmark report.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Decision primitives: choice / score / yes-no probabilities from one prefill, without generating text.
    /// One question from flags, or a JSONL file of items; prints one JSON line per decision (see
    /// docs/commands/decide.md).
    Decide {
        /// Model path (GGUF, `.nexus`, safetensors folder, `ollama:` / `lmstudio:` reference).
        model: PathBuf,
        /// JSONL file: one `{"id", "kind", "question", "options", "answer"?, "mode"?, "chat"?}` object per line.
        #[arg(long)]
        items: Option<PathBuf>,
        /// Single question (instead of --items).
        #[arg(long)]
        question: Option<String>,
        /// One option (repeat for each option; not used with --kind yes-no).
        #[arg(long = "option")]
        options: Vec<String>,
        /// choice, score or yes-no (single question only).
        #[arg(long, default_value = "choice")]
        kind: String,
        /// label or sequence (default: label up to 26 options, else sequence).
        #[arg(long)]
        mode: Option<String>,
        /// Use the plain prompt with an "Answer:" cue instead of the chat template (single question only).
        #[arg(long, default_value_t = false)]
        no_chat: bool,
        /// Also generate the answer greedily (at most N tokens, 1..=64) and time it, for comparison.
        #[arg(long)]
        compare_generate: Option<usize>,
        /// Stop after this many items.
        #[arg(long)]
        limit: Option<usize>,
        /// Memory in MiB that the layer plan counts with. A planning value: it does not limit what the process uses.
        #[arg(long)]
        ram_budget_mb: Option<u64>,
        // Boxed: these options are only used together with --escalate-below and would make every command larger.
        #[command(flatten)]
        escalate: Box<EscalateOptions>,
    },
    /// Guard-model detector: runs Qwen3Guard-Gen on conversations and prints one JSON verdict per line
    /// (label probabilities, categories, refusal, `qwen3guard/*` classifier scores for the NXDB guard registry; see
    /// docs/commands/nexus-runtime-guard.md). Turn text is never echoed.
    Guard {
        /// Qwen3Guard-Gen model path (safetensors folder, GGUF, `.nexus`).
        model: PathBuf,
        /// JSONL file: one `{"id", "turns": [{"role": "user"|"assistant"|"system", "content"}]}` object per line.
        #[arg(long)]
        items: Option<PathBuf>,
        /// Single user message to check (instead of --items).
        #[arg(long)]
        prompt: Option<String>,
        /// With --prompt: the assistant reply to check (response moderation).
        #[arg(long)]
        response: Option<String>,
        /// Stop after this many items.
        #[arg(long)]
        limit: Option<usize>,
        /// Memory in MiB that the layer plan counts with. A planning value: it does not limit what the process uses.
        #[arg(long)]
        ram_budget_mb: Option<u64>,
    },
}

/// NXDB-9c: one line of a `guard --items` file.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardItem {
    id: String,
    turns: Vec<nexus_runtime::guard_model::Turn>,
}

/// NXDB-9c: classifies conversations and prints one JSON line each (`{"id", "verdict"}` or `{"id", "error"}`). A
/// conversation the guard refuses (too long, wrong shape) gets an error line instead of stopping the run; the error
/// text is fixed, never the turn text (CWE-532). The first item is run once untimed to page the weights in.
fn run_guard(
    engine: &NexusEngine,
    items: Vec<(String, Vec<nexus_runtime::guard_model::Turn>)>,
) -> nexus_runtime::Result<()> {
    use nexus_runtime::guard_model as gm;
    let mut out = io::stdout().lock();
    // One session for the whole file: each template head is prefilled once and reused (state copied per item).
    let mut session = gm::GuardSession::new(engine);
    if let Some((_, t)) = items.first() {
        let _ = session.classify(t);
    }
    for (id, turns) in items {
        let line = match session.classify(&turns) {
            Ok(v) => serde_json::json!({ "id": id, "verdict": v }),
            Err(e) => serde_json::json!({ "id": id, "error": e.to_string() }),
        };
        writeln!(out, "{}", serde_json::to_string(&line)?)?;
        out.flush()?;
    }
    Ok(())
}

/// NXDB-27: one line of a `decide --items` file.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DecideItem {
    id: String,
    #[serde(flatten)]
    req: nexus_runtime::decision::DecisionRequest,
    /// Index of the correct option, when known (kept for scoring; never shown to the model).
    #[serde(default)]
    answer: Option<usize>,
}

/// NXDB-27: runs decisions and prints one JSON line each. Items file capped at 64 MiB and 100,000 lines; ids at 128
/// bytes of `[A-Za-z0-9._:-]` (CWE-400, CWE-117). Question text is not echoed to the output.
fn run_decide(
    engine: &NexusEngine,
    items: Vec<(
        String,
        nexus_runtime::decision::DecisionRequest,
        Option<usize>,
    )>,
    compare_generate: Option<usize>,
) -> nexus_runtime::Result<()> {
    use nexus_runtime::decision as dc;
    // The whole list is checked before the first answer, so one bad item is named at once instead of ending a long
    // run in the middle.
    for (id, req, _) in &items {
        dc::validate(req)
            .map_err(|e| nexus_runtime::RuntimeError::InvalidInput(format!("item {id}: {e}")))?;
    }
    let mut out = io::stdout().lock();
    // Warm-up: one untimed decision (and generation) on the first item, so the first timed item does not pay for
    // paging the weights in.
    if let Some((_, req, _)) = items.first() {
        dc::decide(engine, req)?;
        if let Some(n) = compare_generate {
            dc::generate_for_comparison(engine, req, n)?;
        }
    }
    for (id, req, answer) in items {
        let mut gen = serde_json::Value::Null;
        if let Some(n) = compare_generate {
            // Generation first, so neither path benefits from work the other did.
            let (choice, tokens, ms) = dc::generate_for_comparison(engine, &req, n)?;
            gen =
                serde_json::json!({ "choice": choice, "generated_tokens": tokens, "total_ms": ms });
        }
        let r = dc::decide(engine, &req)?;
        let line = serde_json::json!({ "id": id, "answer": answer, "result": r, "generate": gen });
        writeln!(out, "{}", serde_json::to_string(&line)?)?;
        out.flush()?;
    }
    Ok(())
}

/// NBS-48 / NXDB-74: decisions with a second model for the unsure ones. One JSON line per item on stdout, in input
/// order, after the last answer; short notes on stderr while it runs.
///
/// Errors: as `decide_escalate::run`; also when the second model failed. The lines are printed first in that case, so
/// no answer is lost, but the command ends with exit code 1 (CWE-636: a fault never looks like a success).
fn run_decide_escalating(
    plan: &nexus_runtime::decide_escalate::Plan,
    items: &[nexus_runtime::decide_escalate::Item],
    ram_budget_mb: Option<u64>,
) -> nexus_runtime::Result<()> {
    use nexus_runtime::decide_escalate::{self as de, Decider};
    let load = |path: &std::path::Path| -> nexus_runtime::Result<Decider> {
        let engine = NexusEngine::load(path, ram_budget_mb)?;
        Ok(Box::new(move |req| {
            nexus_runtime::decision::decide(&engine, req)
        }))
    };
    let report = de::run(plan, items, load, |n| eprintln!("decide: {n}"))?;
    let mut out = io::stdout().lock();
    for line in &report.lines {
        writeln!(out, "{}", serde_json::to_string(line)?)?;
    }
    out.flush()?;
    match report.failed {
        Some(why) => Err(nexus_runtime::RuntimeError::InvalidInput(why)),
        None => Ok(()),
    }
}

/// `nexus-runtime telemetry ...` actions (see docs/commands/telemetry-tail.md).
#[derive(Debug, Subcommand)]
enum TelemetryAction {
    /// Poll GET /v1/nexus/telemetry/recent and print one line per event. The management token is read from
    /// NEXUS_MANAGEMENT_TOKEN only (never a flag, so it stays out of the process list).
    Tail {
        /// Base URL (default http://127.0.0.1:11436 for the runtime, http://127.0.0.1:11435 for the
        /// db source). Plain http only to 127.0.0.1, ::1 or localhost; other hosts need https.
        #[arg(long)]
        url: Option<String>,
        /// Which bus to read: `runtime` (shared telemetry) or `db` (SQLite-NX database topics
        /// db.cursor, db.hybrid, ... on nexus-proxy).
        #[arg(long, default_value = "runtime")]
        source: String,
        /// Comma-separated topics (a-z 0-9 _ . : -, at most 32); empty for all topics.
        #[arg(long, default_value = "")]
        topics: String,
        /// Poll interval in milliseconds (clamped to 100..=60000).
        #[arg(long, default_value_t = 500)]
        interval_ms: u64,
        /// Stop after this many polls (default: run until interrupted).
        #[arg(long)]
        polls: Option<u64>,
        /// Also print the bus counters after each page with events.
        #[arg(long, default_value_t = false)]
        stats: bool,
    },
}

/// `nexus-runtime passive ...` actions (see docs/commands/passive.md).
#[derive(Debug, Subcommand)]
enum PassiveAction {
    /// Show the policy, each model's generations and today's budget use.
    Status,
    /// Allow a model to train passively (adds or updates its entry).
    Enable {
        /// Model id (a-z 0-9 . _ -, 1-64 characters).
        id: String,
        /// Absolute path of the base `.safetensors` (native MLP for now).
        #[arg(long)]
        base: String,
        /// Absolute path of the approved `.jsonl` dataset.
        #[arg(long)]
        dataset: String,
        #[arg(long, default_value_t = 4)]
        rank: usize,
        #[arg(long, default_value_t = 8.0)]
        alpha: f32,
        #[arg(long, default_value_t = 20)]
        epochs: usize,
        #[arg(long, default_value_t = 0.05)]
        lr: f32,
        #[arg(long, default_value_t = 32)]
        batch: usize,
        /// Let the runtime choose and keep improving the learning rate, rank
        /// and alpha for this model (then --lr, --rank and --alpha are ignored).
        #[arg(long)]
        auto_tune: bool,
        /// Train with differential privacy (DP-SGD): Gaussian noise multiplier
        /// (0.3-20, 1.0 is a common start). Off when not given.
        #[arg(long)]
        dp_noise: Option<f64>,
        /// DP per-example clip norm (with --dp-noise).
        #[arg(long, default_value_t = 1.0)]
        dp_clip: f64,
        /// DP target delta (with --dp-noise; at most 0.001, keep it below 1 / rows).
        #[arg(long, default_value_t = 1e-5)]
        dp_delta: f64,
        /// DP total privacy budget for this model's data (composed over runs).
        #[arg(long, default_value_t = 10.0)]
        dp_max_epsilon: f64,
        /// Most optimiser steps per passive run (1-1000000): short local runs between network rounds
        /// (DiLoCo). Default: every step of --epochs.
        #[arg(long)]
        max_steps_per_run: Option<usize>,
    },
    /// Show a model's automatic-tuning profile and the setting its next run
    /// will use, or start the profile over with --reset.
    Tune {
        id: String,
        /// Delete the profile; the next auto-tuned run probes again.
        #[arg(long)]
        reset: bool,
    },
    /// Turn passive training off for a model (keeps its entry and generations).
    Disable { id: String },
    /// Train one candidate now (skips the idle and power checks, never the
    /// growth limits, budget or generation limit).
    RunOnce {
        id: String,
        /// Growth limits policy file (default: NEXUS_GROWTH_LIMITS or the per-user file).
        #[arg(long)]
        growth_limits: Option<PathBuf>,
        /// Update signing key (default: NEXUS_UPDATE_KEY or the per-user key).
        #[arg(long)]
        key: Option<PathBuf>,
    },
}

/// Runs one `passive` action and prints JSON.
///
/// SECURITY: policy edits are validated (and the files they name checked)
/// before saving; `run-once` resolves the growth limits first so a broken
/// limits file stops it (fail closed); see `passive_train.rs`.
fn run_passive(
    policy: Option<PathBuf>,
    state: Option<PathBuf>,
    action: PassiveAction,
) -> Result<(), String> {
    use nexus_runtime::passive_train as pt;
    let path = policy
        .or_else(pt::default_policy_path)
        .ok_or("no passive training file location: pass --policy or set NEXUS_PASSIVE_TRAINING")?;
    let state_root = state.unwrap_or_else(|| pt::default_state_dir(&path));
    let mut pol = pt::load_policy(&path)?;
    let out = match action {
        PassiveAction::Status => {
            let now = nexus_runtime::nxu::unix_now();
            // Only the server knows how long it has been idle, so this command
            // checks everything else: the switch, the power, the budget and
            // the number of generations.
            let inputs = pt::GateInputs {
                idle_secs: u64::MAX,
                on_ac_power: pt::on_ac_power(),
                requests_in_flight: 0,
            };
            let mut models = Vec::new();
            for m in &pol.models {
                let st = pt::load_state(&state_root, &m.id)?;
                models.push(serde_json::json!({
                    "id": m.id, "enabled": m.enabled, "kind": m.kind,
                    "runs": st.runs, "generations": st.generations,
                    "minutes_used_today": st.minutes_used_on(now.div_euclid(86_400)),
                    "waiting_for": pt::waiting_for(&pol, &st, &m.id, now, inputs),
                }));
            }
            serde_json::json!({
                "policy_file": path.display().to_string(),
                "state_folder": state_root.display().to_string(),
                "on_ac_power": inputs.on_ac_power,
                "policy": pol, "models": models,
            })
        }
        PassiveAction::Enable {
            id,
            base,
            dataset,
            rank,
            alpha,
            epochs,
            lr,
            batch,
            auto_tune,
            dp_noise,
            dp_clip,
            dp_delta,
            dp_max_epsilon,
            max_steps_per_run,
        } => {
            // SECURITY: check the files now too, so a typo is caught at enable time (CWE-22, CWE-59).
            nexus_runtime::native_io::validate_input_file(
                &base,
                "safetensors",
                2 * 1024 * 1024 * 1024,
            )?;
            nexus_runtime::native_io::validate_input_file(
                &dataset,
                "jsonl",
                nexus_runtime::train_native::MAX_DATASET_BYTES,
            )?;
            let entry = pt::PassiveModel {
                id: id.clone(),
                enabled: true,
                kind: "mlp_lora".into(),
                base,
                dataset,
                rank,
                alpha,
                epochs,
                lr,
                batch,
                auto_tune,
                dp: dp_noise.map(|n| pt::PassiveDp {
                    noise_multiplier: n,
                    clip_norm: dp_clip,
                    delta: dp_delta,
                    max_epsilon: dp_max_epsilon,
                }),
                max_steps_per_run,
            };
            // SECURITY: range-check the DP settings before saving (CWE-20).
            if let Some(d) = &entry.dp {
                nexus_runtime::dp::DpParams {
                    noise_multiplier: d.noise_multiplier,
                    clip_norm: d.clip_norm,
                    delta: d.delta,
                }
                .validate()?;
            }
            match pol.models.iter_mut().find(|m| m.id == id) {
                Some(m) => *m = entry,
                None => pol.models.push(entry),
            }
            pt::save_policy(&path, &pol)?;
            serde_json::json!({"saved": true, "policy_file": path.display().to_string(), "model": id, "enabled": true})
        }
        PassiveAction::Tune { id, reset } => {
            let m = pol.model(&id).ok_or("this model is not listed")?;
            if reset {
                let removed = pt::reset_profile(&state_root, &id)?;
                serde_json::json!({"model": id, "reset": removed})
            } else {
                // SECURITY: same path checks as a run before hashing the base (CWE-22, CWE-59).
                let base = nexus_runtime::native_io::validate_input_file(
                    &m.base,
                    "safetensors",
                    2 * 1024 * 1024 * 1024,
                )?;
                let sha = nexus_runtime::native_io::sha256_file(&base)?;
                let prof = pt::load_profile(&state_root, &id, &sha)?;
                let cap = pol.local_max_rel_norm_milli as f64 / 1000.0;
                let steps = prof.trials.last().map(|t| t.steps);
                serde_json::json!({
                    "model": id,
                    "auto_tune": m.auto_tune,
                    "next": prof.next(steps, cap),
                    "best": prof.best(prof.lr_limit(steps, cap)).map(|(lr, rank, gain)| serde_json::json!({"lr": lr, "rank": rank, "heldout_gain": gain})),
                    "lr_limit": prof.lr_limit(steps, cap),
                    "profile": prof,
                })
            }
        }
        PassiveAction::Disable { id } => {
            let m = pol
                .models
                .iter_mut()
                .find(|m| m.id == id)
                .ok_or("this model is not listed")?;
            m.enabled = false;
            pt::save_policy(&path, &pol)?;
            serde_json::json!({"saved": true, "model": id, "enabled": false})
        }
        PassiveAction::RunOnce {
            id,
            growth_limits,
            key,
        } => {
            let (limits, _) = nexus_runtime::growth_limits::resolve(
                growth_limits.as_deref(),
                &Default::default(),
            )?;
            let key_path = key
                .or_else(nexus_runtime::nxu::default_key_path)
                .ok_or("no key location: pass --key or set NEXUS_UPDATE_KEY")?;
            let signing = nexus_runtime::nxu::load_update_key(&key_path)?;
            let rep = pt::run_once(
                &pol,
                &limits,
                &state_root,
                &signing,
                &id,
                nexus_runtime::nxu::unix_now(),
            )?;
            serde_json::json!({"report": rep, "growth_limits": limits.summary()})
        }
    };
    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    Ok(())
}

/// `nexus-runtime swarm ...` actions (see docs/commands/swarm.md).
#[derive(Debug, Subcommand)]
enum SwarmAction {
    /// Show the effective state, the settings and the node id.
    Status,
    /// Print the consent text and its version.
    Consent,
    /// Turn the swarm on. Without --accept it only prints the consent text.
    Enable {
        /// Accept the consent text shown by `swarm consent`.
        #[arg(long)]
        accept: bool,
    },
    /// Turn the swarm off (saved).
    Disable,
    /// Kill switch: off now and saved off.
    Kill,
    /// Change one switch: lan_listen, seed, share_nxn, share_nxu, share_diag, share_community, share_ipfs, share_bench,
    /// inference, training (on/off),
    /// inference_peers, training_peers (trusted/all), advert_work_bits, min_peer_work_bits (0-28, proof of work).
    Set { key: String, value: String },
    /// Add or remove a trusted peer (64-character node id).
    Trust {
        /// add or remove
        op: String,
        node_id: String,
    },
    /// Swarm grants: `on` / `off` accepts grants at all; `add <key>` / `remove <key>` pins or
    /// unpins an issuer (64-character Ed25519 public key, at most 4). Off and empty by default. `pq-on` also requires
    /// a pinned ML-DSA-65 key: until one is pinned with `add-pq <key_id>`, every grant is refused.
    Grants {
        /// on, off, add, remove, own-peering-on, own-peering-off, pq-on, pq-off, add-pq or remove-pq
        op: String,
        /// The issuer key for add / remove, or the ML-DSA-65 key id (16 lowercase hex) for add-pq / remove-pq.
        key: Option<String>,
    },
    /// Replace the STUN server list (host:port, comma separated). `default` restores the NEXUS list.
    Stun { servers: String },
    /// Create the node key if missing and print the node id.
    Identity,
}

/// DIAG-6 collector: joins the swarm with a throw-away identity and `share_diag` on (sharing nothing itself), keeps
/// valid reports under the caps, then writes the summary and log.
///
/// # Security
/// Every report is untrusted: validated, re-serialized, named by our own hash, capped (see
/// `diagnostics_public::Collector`). The collector's own swarm switches are fixed here (only `share_diag`), not taken
/// from the settings file, so collecting never turns on seeding, training or inference (NIST AC-3).
async fn run_diag_collect(
    out: PathBuf,
    caps: nexus_runtime::diagnostics_public::CollectCaps,
    settings: Option<PathBuf>,
    lan_port: Option<u16>,
) -> Result<(), String> {
    use nexus_runtime::diagnostics_public::Collector;
    use nexus_swarm::settings::{self as ss, SwarmSettings, CONSENT_VERSION};
    let mut c = Collector::new(&out, caps)?;
    let user = settings
        .or_else(nexus_runtime::swarm_api::default_settings_path)
        .and_then(|p| ss::load(&p).ok())
        .unwrap_or_default();
    // SECURITY: only the server lists come from the user's file; every sharing switch is off except share_diag.
    let s = SwarmSettings {
        enabled: true,
        consent_version: CONSENT_VERSION,
        lan_listen: true,
        seed: false,
        share_diag: true,
        stun_servers: user.stun_servers,
        rendezvous: user.rendezvous,
        relays: user.relays,
        ..Default::default()
    };
    // A throw-away identity: collections are not linkable to this computer's swarm id.
    let id = std::sync::Arc::new(
        nexus_swarm::identity::NodeIdentity::ephemeral().map_err(|e| e.to_string())?,
    );
    let mut cfg = nexus_swarm::manager::ManagerConfig::new(s, id, out.join("swarm-state"));
    if let Some(p) = lan_port {
        cfg.lan = Some((nexus_swarm::discovery::LAN_GROUP_V4, p));
    }
    let manager = nexus_swarm::manager::SwarmManager::start(cfg)
        .await
        .map_err(|e| format!("swarm: {e}"))?;
    let mut rx = manager
        .subscribe_diagnostics()
        .map_err(|e| format!("swarm: {e}"))?;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(c.caps().seconds);
    loop {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some(blob)) => {
                if !c.take(blob.from_node, &blob.bytes) {
                    break;
                }
            }
            Ok(None) => break,
            Err(_) => {
                c.log.stopped_by.get_or_insert("seconds");
                break;
            }
        }
    }
    drop(rx);
    manager.stop();
    let summary = c.finish()?;
    println!(
        "{}",
        serde_json::to_string_pretty(
            &serde_json::json!({"out": out.display().to_string(), "log": c.log, "summary": summary})
        )
        .unwrap_or_default()
    );
    Ok(())
}

fn run_swarm(settings: Option<PathBuf>, action: SwarmAction) -> Result<(), String> {
    use nexus_runtime::swarm_api as sa;
    use nexus_swarm::settings::{self as ss, Scope, CONSENT_TEXT, CONSENT_VERSION};
    let path = settings
        .or_else(sa::default_settings_path)
        .ok_or("no swarm settings location: pass --settings or set NEXUS_SWARM_SETTINGS")?;
    let on_off = |v: &str| match v {
        "on" | "true" => Ok(true),
        "off" | "false" => Ok(false),
        _ => Err("value must be on or off".to_string()),
    };
    let out = match action {
        SwarmAction::Status => {
            let s = ss::load(&path)?;
            serde_json::json!({"file": path.display().to_string(), "status": sa::status_view(Some(&path)), "settings": sa::settings_view(&s)})
        }
        SwarmAction::Consent => {
            serde_json::json!({"version": CONSENT_VERSION, "text": CONSENT_TEXT})
        }
        SwarmAction::Enable { accept } => {
            if !accept {
                println!("{CONSENT_TEXT}\n\nRe-run with --accept to agree (consent version {CONSENT_VERSION}).");
                return Err("consent not given".into());
            }
            let mut s = ss::load(&path)?;
            let ev = sa::apply_change(
                &mut s,
                &sa::SettingsChange {
                    enabled: Some(true),
                    accept_consent: Some(CONSENT_VERSION),
                    ..Default::default()
                },
            )?;
            sa::save_settings(&path, &s)?;
            sa::record_events(&ev);
            serde_json::json!({"saved": true, "enabled": true, "consent_version": CONSENT_VERSION})
        }
        SwarmAction::Disable => {
            let mut s = ss::load(&path)?;
            let ev = sa::apply_change(
                &mut s,
                &sa::SettingsChange {
                    enabled: Some(false),
                    ..Default::default()
                },
            )?;
            sa::save_settings(&path, &s)?;
            sa::record_events(&ev);
            serde_json::json!({"saved": true, "enabled": false})
        }
        SwarmAction::Kill => {
            sa::kill_now(Some(&path))?;
            serde_json::json!({"saved": true, "enabled": false, "state": "killed"})
        }
        SwarmAction::Set { key, value }
            if key == "advert_work_bits" || key == "min_peer_work_bits" =>
        {
            // NT-10 proof-of-work settings: plain numbers, range-checked by SwarmSettings::validate (0..=28).
            let mut s = ss::load(&path)?;
            let bits: u8 = value
                .parse()
                .map_err(|_| "value must be a whole number 0..=28".to_string())?;
            if key == "advert_work_bits" {
                s.advert_work_bits = bits;
            } else {
                s.min_peer_work_bits = bits;
            }
            s.validate()?;
            sa::save_settings(&path, &s)?;
            serde_json::json!({"saved": true, "advert_work_bits": s.advert_work_bits, "min_peer_work_bits": s.min_peer_work_bits})
        }
        SwarmAction::Set { key, value } => {
            let mut s = ss::load(&path)?;
            let mut c = sa::SettingsChange::default();
            let scope = |v: &str| match v {
                "trusted" => Ok(Scope::Trusted),
                "all" => Ok(Scope::All),
                _ => Err("value must be trusted or all".to_string()),
            };
            match key.as_str() {
                "lan_listen" => c.lan_listen = Some(on_off(&value)?),
                "seed" => c.seed = Some(on_off(&value)?),
                "share_nxn" => c.share_nxn = Some(on_off(&value)?),
                "share_nxu" => c.share_nxu = Some(on_off(&value)?),
                "share_diag" => c.share_diag = Some(on_off(&value)?),
                "share_community" => c.share_community = Some(on_off(&value)?),
                "share_ipfs" => c.share_ipfs = Some(on_off(&value)?),
                "share_bench" => c.share_bench = Some(on_off(&value)?),
                "inference" => c.inference_enabled = Some(on_off(&value)?),
                "training" => c.training_enabled = Some(on_off(&value)?),
                "inference_peers" => c.inference_peers = Some(scope(&value)?),
                "training_peers" => c.training_peers = Some(scope(&value)?),
                _ => return Err("unknown key (see `nexus-runtime swarm set --help`)".into()),
            }
            if value == "all" {
                eprintln!("WARNING: with 'all', any authenticated NEXUS peer can see the prompts or data it computes on.");
            }
            let ev = sa::apply_change(&mut s, &c)?;
            sa::save_settings(&path, &s)?;
            sa::record_events(&ev);
            serde_json::json!({"saved": true, "settings": sa::settings_view(&s)})
        }
        SwarmAction::Trust { op, node_id } => {
            let mut s = ss::load(&path)?;
            match op.as_str() {
                "add" => {
                    if !s.trusted_peers.contains(&node_id) {
                        s.trusted_peers.push(node_id.clone());
                    }
                }
                "remove" => s.trusted_peers.retain(|p| p != &node_id),
                _ => return Err("op must be add or remove".into()),
            }
            sa::save_settings(&path, &s)?;
            sa::record_events(&[if op == "add" {
                "trusted-peer-added"
            } else {
                "trusted-peer-removed"
            }]);
            serde_json::json!({"saved": true, "trusted_peers": s.trusted_peers})
        }
        SwarmAction::Grants { op, key } => {
            let mut s = ss::load(&path)?;
            // SECURITY: key format and the issuer cap are checked by `SwarmSettings::validate` in `save` (CWE-20).
            let ev = match (op.as_str(), key) {
                ("on", None) => {
                    s.grants.accept = true;
                    "swarm-grants-on"
                }
                ("off", None) => {
                    s.grants.accept = false;
                    "swarm-grants-off"
                }
                ("add", Some(k)) => {
                    if !s.grants.issuers.contains(&k) {
                        s.grants.issuers.push(k);
                    }
                    "swarm-grant-issuer-added"
                }
                ("remove", Some(k)) => {
                    s.grants.issuers.retain(|p| p != &k);
                    "swarm-grant-issuer-removed"
                }
                // P2P-AI ADR-039 M6 option B: grantless head-only runs (counts only while grants are on).
                ("own-peering-on", None) => {
                    s.grants.own_peering = true;
                    "swarm-grants-own-peering-on"
                }
                ("own-peering-off", None) => {
                    s.grants.own_peering = false;
                    "swarm-grants-own-peering-off"
                }
                ("pq-on", None) => {
                    s.grants.require_pq = true;
                    "swarm-grants-require-pq-on"
                }
                ("pq-off", None) => {
                    s.grants.require_pq = false;
                    "swarm-grants-require-pq-off"
                }
                ("add-pq", Some(k)) => {
                    if !s.grants.pq_issuers.contains(&k) {
                        s.grants.pq_issuers.push(k);
                    }
                    "swarm-grant-pq-issuer-added"
                }
                ("remove-pq", Some(k)) => {
                    s.grants.pq_issuers.retain(|p| p != &k);
                    "swarm-grant-pq-issuer-removed"
                }
                _ => return Err("use: grants on | off | add <key> | remove <key> | own-peering-on | own-peering-off | pq-on | pq-off | add-pq <key_id> | remove-pq <key_id>".into()),
            };
            sa::save_settings(&path, &s)?;
            sa::record_events(&[ev]);
            serde_json::json!({"saved": true, "grants": {"accept": s.grants.accept, "issuers": s.grants.issuers, "own_peering": s.grants.own_peering, "require_pq": s.grants.require_pq, "pq_issuers": s.grants.pq_issuers}, "note": sa::grants_note(&s)})
        }
        SwarmAction::Stun { servers } => {
            let mut s = ss::load(&path)?;
            s.stun_servers = if servers == "default" {
                nexus_swarm::servers::DEFAULT_STUN_SERVERS
                    .iter()
                    .map(|x| x.to_string())
                    .collect()
            } else {
                servers
                    .split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            };
            sa::save_settings(&path, &s)?;
            sa::record_events(&["stun-list-changed"]);
            serde_json::json!({"saved": true, "stun_servers": s.stun_servers})
        }
        SwarmAction::Identity => {
            sa::prepare_settings_folder(&path)?;
            let id =
                nexus_swarm::identity::NodeIdentity::load_or_create(&sa::identity_path(&path))?;
            serde_json::json!({"node_id": id.node_id()})
        }
    };
    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    Ok(())
}

/// `nexus-runtime nxn ...` actions (see docs/commands/nxn.md).
#[derive(Debug, Subcommand)]
enum NxnAction {
    /// Measure a `.nexus` model (gate off, calibrated per-layer profile, sffn levels) and write a signed `.nxn`
    /// profile next to it. Never overwrites an existing file.
    Profile {
        /// The `.nexus` model (must record a payload digest).
        #[arg(long)]
        model: PathBuf,
        /// Output `.nxn` path (default: `<model>.nxn`; must not exist).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Energy fraction calibration may drop per vector (0.001..=0.5).
        #[arg(long, default_value_t = 0.05)]
        eps: f32,
        /// Percentile of the per-token needed keep used per layer (0.5..=1).
        #[arg(long, default_value_t = 0.9)]
        percentile: f32,
        /// Largest perplexity rise a suggested level may cost, in percent (0..=100).
        #[arg(long, default_value_t = 3.0)]
        max_rise_percent: f64,
        /// Calibration text file (default: a built-in English passage). At most 64 KiB.
        #[arg(long)]
        calibration_text: Option<PathBuf>,
        /// Evaluation text file (default: a different built-in passage). At most 64 KiB.
        #[arg(long)]
        eval_text: Option<PathBuf>,
        /// Signing key (default: NEXUS_UPDATE_KEY or the per-user update-signing key).
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// Measure how well a model predicts a text: perplexity and ms per token of a `.nexus`, `.nxm` or GGUF model over
    /// a text file, gate off, token by token on a fresh state. Prints JSON; writes nothing.
    Perplexity {
        /// The model file.
        #[arg(long)]
        model: PathBuf,
        /// Evaluation text (regular UTF-8 file, at most 64 KiB).
        #[arg(long)]
        text: PathBuf,
        /// Score at most this many tokens of the text (2..=4096).
        #[arg(long, default_value_t = 512)]
        max_tokens: usize,
    },
    /// Verify a `.nxn` profile against a model and print it as JSON. Exit code 1 when it is refused.
    Inspect {
        /// The `.nexus` model the profile is for.
        #[arg(long)]
        model: PathBuf,
        /// The `.nxn` file (default: `<model>.nxn`).
        #[arg(long)]
        file: Option<PathBuf>,
        /// Extra trusted key id (16 lowercase hex characters); repeatable. This installation's own key is always
        /// trusted when its key file exists.
        #[arg(long = "trust")]
        trust: Vec<String>,
        /// Signing key file whose id is trusted (default: NEXUS_UPDATE_KEY or the per-user key).
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// Write a signed efferent profile (measured output-side numbers) for a generator component.
    /// Only the `sd-turbo` preset exists today; the component is the SD-Turbo U-Net file, named by its SHA-256.
    /// Never overwrites an existing file.
    Efferent {
        /// The SD-Turbo folder (its `unet/diffusion_pytorch_model.safetensors` is the component).
        #[arg(long)]
        component_dir: PathBuf,
        /// Which measured values to write (`sd-turbo`).
        #[arg(long, default_value = "sd-turbo")]
        preset: String,
        /// Output `.nxn` path (default: `<component-dir>/efferent.nxn`; must not exist).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Signing key (default: NEXUS_UPDATE_KEY or the per-user update-signing key).
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// Verify an efferent profile against its component and print it as JSON (exit 1 when refused).
    InspectEfferent {
        /// The SD-Turbo folder the profile is for.
        #[arg(long)]
        component_dir: PathBuf,
        /// The `.nxn` file (default: `<component-dir>/efferent.nxn`).
        #[arg(long)]
        file: Option<PathBuf>,
        /// Extra trusted key id (16 lowercase hex characters); repeatable.
        #[arg(long = "trust")]
        trust: Vec<String>,
        /// Signing key file whose id is trusted (default: NEXUS_UPDATE_KEY or the per-user key).
        #[arg(long)]
        key: Option<PathBuf>,
    },
}

/// The component digest of an SD-Turbo folder: SHA-256 of its U-Net file (the same digest the image engine
/// records as `model_sha256`). Regular files only (CWE-59).
fn sd_turbo_component_digest(dir: &std::path::Path) -> Result<[u8; 32], String> {
    let unet = dir.join("unet").join("diffusion_pytorch_model.safetensors");
    let meta = std::fs::symlink_metadata(&unet)
        .map_err(|_| "no unet/diffusion_pytorch_model.safetensors in the folder".to_string())?;
    // A symlinked folder entry is allowed (models are often linked), but the file itself must resolve to a regular file.
    if !(meta.file_type().is_file()
        || std::fs::metadata(&unet)
            .map(|m| m.is_file())
            .unwrap_or(false))
    {
        return Err("the U-Net is not a regular file".into());
    }
    let hexd = nexus_runtime::native_io::sha256_file(&unet).map_err(|e| e.to_string())?;
    nexus_runtime::nxn::parse_sha256_hex(&hexd).ok_or_else(|| "digest error".to_string())
}

/// `nexus-runtime elastic ...` actions (see docs/commands/elastic.md).
#[derive(Debug, Subcommand)]
enum ElasticAction {
    /// Write the 2-bit (`Q2A`) copy of every routed `Q8_0` / `Q4_0` expert of a MoE model to one sidecar file.
    /// Never overwrites: writes `<out>.partial` and renames it when complete. Prints one JSON report line.
    Sidecar {
        /// The MoE model (any file the runtime loads: `.nexus`, GGUF, split GGUF).
        #[arg(long)]
        model: PathBuf,
        /// Output sidecar path (default: `<model>.q2a`; must not exist).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Check a sidecar against a model: index, identity and ranges, then hash every expert (reads the whole file).
    /// Exit code 1 when it is refused or any expert does not match.
    Verify {
        /// The model the sidecar was built for.
        #[arg(long)]
        model: PathBuf,
        /// The sidecar (default: `<model>.q2a`).
        #[arg(long)]
        file: Option<PathBuf>,
    },
}

/// Runs `nexus-runtime elastic ...`; `Ok(false)` = refused or damaged.
fn run_elastic(action: ElasticAction) -> Result<bool, String> {
    use nexus_runtime::neuro_q2a_sidecar as sc;
    let default = |model: &std::path::Path| PathBuf::from(format!("{}.q2a", model.display()));
    match action {
        ElasticAction::Sidecar { model, out } => {
            let out = out.unwrap_or_else(|| default(&model));
            let engine = nexus_runtime::NexusEngine::load(&model, None)
                .map_err(|e| format!("cannot load the model: {e}"))?;
            let mut last = std::time::Instant::now();
            let report = sc::build(engine.file(), &out, |done, total| {
                if last.elapsed().as_secs() >= 10 || done == total {
                    eprintln!("[nexus-runtime] elastic sidecar: {done}/{total} experts");
                    last = std::time::Instant::now();
                }
            })?;
            println!(
                "{}",
                serde_json::to_string(&report).map_err(|e| e.to_string())?
            );
            Ok(true)
        }
        ElasticAction::Verify { model, file } => {
            let file = file.unwrap_or_else(|| default(&model));
            let engine = nexus_runtime::NexusEngine::load(&model, None)
                .map_err(|e| format!("cannot load the model: {e}"))?;
            let s = match sc::Q2aSidecar::open(&file, engine.file()) {
                Ok(s) => s,
                Err(e) => {
                    println!("{}", serde_json::json!({"ok": false, "error": e}));
                    return Ok(false);
                }
            };
            let bad = s.verify();
            println!(
                "{}",
                serde_json::json!({"ok": bad.is_empty(), "experts": s.len(), "damaged": bad.len(),
                "first_damaged": bad.iter().take(16).collect::<Vec<_>>()})
            );
            Ok(bad.is_empty())
        }
    }
}

/// Built-in calibration and evaluation passages for `nxn profile` (plain English prose, no personal data).
const NXN_CALIBRATION: &str = "The river carried the spring melt down from the mountains, past villages where people \
repaired fences, planted early vegetables and cleaned the stone channels that brought water to the fields. In the \
evenings the market square filled with traders selling bread, cheese, wool and tools, and children ran between the \
stalls while musicians played near the fountain. Travelers arriving by the old road asked for news of the harvest, \
the weather in the high passes, and the price of salt, which had risen after the winter storms closed the coast.";
const NXN_EVAL: &str = "Modern computers store numbers in binary, using patterns of ones and zeros to represent \
values, letters and instructions. A processor reads instructions from memory, performs arithmetic or moves data, \
and writes the results back. Programs are written in languages that people can read and then translated into these \
instructions by a compiler. Careful engineers test their programs with many inputs, measure how fast they run, and \
fix mistakes before the software is released to the people who depend on it every day.";

/// Reads a small text file for `nxn profile` with a size cap and no symlinks (CWE-400, CWE-59).
fn read_small_text(path: &std::path::Path) -> Result<String, String> {
    let meta = std::fs::symlink_metadata(path).map_err(|_| "text file not found".to_string())?;
    if !meta.file_type().is_file() || meta.len() > 64 * 1024 {
        return Err("text file must be a regular file of at most 64 KiB".into());
    }
    std::fs::read_to_string(path).map_err(|_| "text file is not readable UTF-8".into())
}

fn run_nxn(action: NxnAction) -> Result<bool, String> {
    use nexus_runtime::nxn;
    let sidecar = |model: &std::path::Path| PathBuf::from(format!("{}.nxn", model.display()));
    let key_path = |key: Option<PathBuf>| -> Result<PathBuf, String> {
        key.or_else(nexus_runtime::nxu::default_key_path)
            .ok_or_else(|| "no signing key path".to_string())
    };
    let trusted_set = |trust: Vec<String>,
                       key: Option<PathBuf>|
     -> Result<std::collections::BTreeSet<String>, String> {
        let mut trusted = std::collections::BTreeSet::new();
        for t in trust {
            // SECURITY: key ids are exactly 16 lowercase hex characters (CWE-20).
            if t.len() != 16
                || !t
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            {
                return Err("--trust takes a 16-character lowercase hex key id".into());
            }
            trusted.insert(t);
        }
        let kp = key_path(key)?;
        if kp.is_file() {
            trusted
                .insert(nexus_runtime::media_signing::SigningKey::load_or_create_at(&kp)?.key_id());
        }
        Ok(trusted)
    };
    match action {
        NxnAction::Efferent {
            component_dir,
            preset,
            out,
            key,
        } => {
            // SECURITY: allow-list of presets; only measured values are ever written (CWE-20).
            let record = match preset.as_str() {
                "sd-turbo" => nexus_runtime::ogec_profile::EfferentProfile::sd_turbo_measured(),
                _ => return Err("--preset must be sd-turbo".into()),
            };
            let out = out.unwrap_or_else(|| component_dir.join("efferent.nxn"));
            if out.exists() {
                return Err("the output already exists; choose a new name".into());
            }
            let digest = sd_turbo_component_digest(&component_dir)?;
            let signing =
                nexus_runtime::media_signing::SigningKey::load_or_create_at(&key_path(key)?)?;
            let bytes =
                nxn::build_efferent(digest, &record, &signing).map_err(|r| r.code().to_string())?;
            nexus_runtime::nxu::write_update_file(&out, &bytes)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true, "written": out.display().to_string(), "key_id": signing.key_id(),
                    "component_sha256": hex::encode(digest), "profile": record,
                }))
                .unwrap_or_default()
            );
            Ok(true)
        }
        NxnAction::InspectEfferent {
            component_dir,
            file,
            trust,
            key,
        } => {
            let trusted = trusted_set(trust, key)?;
            let file = file.unwrap_or_else(|| component_dir.join("efferent.nxn"));
            let bytes = nexus_runtime::nxu::read_update_file(&file, nxn::MAX_FILE_BYTES as u64)
                .map_err(|_| {
                    "the .nxn file is missing, not a regular file, or too large".to_string()
                })?;
            let digest = sd_turbo_component_digest(&component_dir)?;
            match nxn::parse_efferent(&bytes, &digest, &trusted) {
                Ok(e) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(
                            &serde_json::json!({"ok": true, "efferent": e})
                        )
                        .unwrap_or_default()
                    );
                    Ok(true)
                }
                Err(r) => {
                    println!("{}", serde_json::json!({"ok": false, "refused": r.code()}));
                    Ok(false)
                }
            }
        }
        NxnAction::Profile {
            model,
            out,
            eps,
            percentile,
            max_rise_percent,
            calibration_text,
            eval_text,
            key,
        } => {
            // SECURITY: range-check every number before use (CWE-20, NNS-SR-2).
            if !(0.001..=0.5).contains(&eps)
                || !(0.5..=1.0).contains(&percentile)
                || !(0.0..=100.0).contains(&max_rise_percent)
            {
                return Err(
                    "--eps must be 0.001..=0.5, --percentile 0.5..=1, --max-rise-percent 0..=100"
                        .into(),
                );
            }
            let out = out.unwrap_or_else(|| sidecar(&model));
            if out.exists() {
                return Err("the output already exists; choose a new name".into());
            }
            let engine = NexusEngine::load(&model, None).map_err(|e| e.to_string())?;
            let base = engine.base_payload_sha256().ok_or(
                "the model records no payload digest; recompile it with nexus-ollama compile",
            )?;
            let cal = match calibration_text {
                Some(p) => read_small_text(&p)?,
                None => NXN_CALIBRATION.into(),
            };
            let ev = match eval_text {
                Some(p) => read_small_text(&p)?,
                None => NXN_EVAL.into(),
            };
            let cal_ids = engine.prompt_token_ids(&cal).map_err(|e| e.to_string())?;
            let eval_ids = engine.prompt_token_ids(&ev).map_err(|e| e.to_string())?;
            let report = nxn::profile_model(
                &engine,
                &cal_ids,
                &eval_ids,
                eps,
                percentile,
                max_rise_percent / 100.0,
            )
            .map_err(|e| e.to_string())?;
            let signing =
                nexus_runtime::media_signing::SigningKey::load_or_create_at(&key_path(key)?)?;
            let bytes = nxn::build(
                base,
                &report.gate,
                report.suggestion,
                Some(report.ppl_off as f32),
                report.ppl_suggested.map(|p| p as f32),
                &signing,
            )
            .map_err(|r| r.code().to_string())?;
            nexus_runtime::nxu::write_update_file(&out, &bytes)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true, "written": out.display().to_string(), "key_id": signing.key_id(),
                    "suggested_gate": report.suggestion.gate_setting(), "report": report,
                }))
                .unwrap_or_default()
            );
            Ok(true)
        }
        NxnAction::Perplexity {
            model,
            text,
            max_tokens,
        } => {
            // SECURITY: bounded token count and a size-capped regular text file (CWE-20, CWE-400).
            if !(2..=4096).contains(&max_tokens) {
                return Err("--max-tokens must be 2..=4096".into());
            }
            let body = read_small_text(&text)?;
            let engine = NexusEngine::load(&model, None).map_err(|e| e.to_string())?;
            let mut ids = engine.prompt_token_ids(&body).map_err(|e| e.to_string())?;
            ids.truncate(max_tokens);
            // The gate stays off: this measures the weights as converted, nothing else.
            engine.set_activation_gate(nexus_runtime::neuro_gate::ActivationGate::default());
            let t = std::time::Instant::now();
            let ppl = nxn::perplexity(&engine, &ids).map_err(|e| e.to_string())?;
            let ms = t.elapsed().as_secs_f64() * 1000.0 / ids.len() as f64;
            // Only the file name is printed, never the full path (CWE-200).
            let name = model
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "model": name, "tokens": ids.len(), "perplexity": ppl, "ms_per_token": ms,
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(true)
        }
        NxnAction::Inspect {
            model,
            file,
            trust,
            key,
        } => {
            let file = file.unwrap_or_else(|| sidecar(&model));
            let mut trusted = std::collections::BTreeSet::new();
            for t in trust {
                // SECURITY: key ids are exactly 16 lowercase hex characters (CWE-20).
                if t.len() != 16
                    || !t
                        .bytes()
                        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                {
                    return Err("--trust takes a 16-character lowercase hex key id".into());
                }
                trusted.insert(t);
            }
            // This installation's own key is trusted only if its file already exists (never created here).
            let kp = key_path(key)?;
            if kp.is_file() {
                trusted.insert(
                    nexus_runtime::media_signing::SigningKey::load_or_create_at(&kp)?.key_id(),
                );
            }
            let bytes = nexus_runtime::nxu::read_update_file(&file, nxn::MAX_FILE_BYTES as u64)
                .map_err(|_| {
                    "the .nxn file is missing, not a regular file, or too large".to_string()
                })?;
            let engine = NexusEngine::load(&model, None).map_err(|e| e.to_string())?;
            match engine.load_nxn(&bytes, &trusted) {
                Ok(p) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true, "suggested_gate": p.suggestion.gate_setting(), "profile": p,
                        }))
                        .unwrap_or_default()
                    );
                    Ok(true)
                }
                Err(e) => {
                    println!(
                        "{}",
                        serde_json::json!({"ok": false, "refused": e.to_string()})
                    );
                    Ok(false)
                }
            }
        }
    }
}

/// `nexus-runtime update ...` actions (see docs/commands/update.md).
#[derive(Debug, Subcommand)]
enum GenerationsAction {
    /// Every model's generations, the enabled one and the provenance links (JSON).
    List,
    /// Verify a `.nxu` against the model and store it as a generation.
    Add {
        /// Name of a model that `serve` can load: a file in the models folder, or a GGUF, safetensors, Ollama or
        /// LM Studio model that loads directly.
        model: String,
        /// The `.nxu` update file.
        file: PathBuf,
        /// Also make it the enabled generation.
        #[arg(long)]
        enable: bool,
    },
    /// Make one generation the one applied when the model loads.
    Enable {
        model: String,
        /// Update id (full, or a unique prefix of at least 8 hex characters).
        update_id: String,
    },
    /// Apply no generation at load (all stay stored).
    Disable { model: String },
    /// Delete a generation and its file (not the enabled one, not a parent of another stored one).
    Delete { model: String, update_id: String },
    /// The provenance chain from a generation back through its stored parents.
    Chain { model: String, update_id: String },
}

#[derive(Subcommand, Debug)]
enum NetworkTrainingAction {
    /// The policy and, per listed model, the inbox counters (JSON).
    Status,
    /// Receive, check and merge updates for MODEL.
    Enable {
        model: String,
        /// Also publish merged rounds and the model's own enabled local generation (DP-checked first).
        #[arg(long)]
        publish: bool,
    },
    /// Stop network training for MODEL (its stored generations stay).
    Disable { model: String },
}

#[derive(Subcommand, Debug)]
enum UpdateAction {
    /// Sign a LoRA adapter (.safetensors, PEFT names accepted) for a base model
    /// into a new `.nxu` file. Never overwrites an existing file.
    Sign {
        /// Adapter `.safetensors` with `<target>.lora_A.weight` / `.lora_B.weight` tensors.
        #[arg(long)]
        adapter: PathBuf,
        /// Base model `.safetensors` the adapter was trained on (hashed and shape-checked).
        #[arg(long)]
        base: PathBuf,
        /// Output `.nxu` path (must not exist).
        #[arg(long)]
        out: PathBuf,
        /// Base family id written into the manifest ([a-z0-9._-], 1-32 chars).
        #[arg(long)]
        arch: String,
        /// LoRA alpha (scaling is alpha / rank).
        #[arg(long)]
        alpha: f64,
        /// Training rows used (a claim shown to people, not trusted).
        #[arg(long, default_value_t = 0)]
        rows: u64,
        /// Optimiser steps used (a claim).
        #[arg(long, default_value_t = 0)]
        steps: u64,
        /// Differential-privacy epsilon of the training run, if DP was used.
        #[arg(long)]
        dp_epsilon: Option<f64>,
        /// Per-example clip norm of the training run (0 = none).
        #[arg(long, default_value_t = 0.0)]
        clip_norm: f64,
        /// SHA-256 of the generation this adapter was trained from.
        #[arg(long)]
        parent: Option<String>,
        /// Validity in days (1-30).
        #[arg(long, default_value_t = 30)]
        lifetime_days: i64,
        /// Signing key file (default: NEXUS_UPDATE_KEY or the per-user
        /// nexus/update-signing/ed25519.pk8; created on first use, owner-only).
        /// The ML-DSA-65 key `mldsa65.pk8` next to it is created/used too.
        #[arg(long)]
        key: Option<PathBuf>,
        /// Write format v1 (Ed25519 only) for peers that cannot read v2 yet. Default: v2 (Ed25519 + ML-DSA-65).
        #[arg(long)]
        classical: bool,
    },
    /// Run every verifier check of a `.nxu` against a base model. Exit code 1
    /// and a reason code on refusal.
    Verify {
        /// The `.nxu` file (untrusted).
        file: PathBuf,
        /// Base model the update claims to apply to: a single-file `.safetensors` or a `.nexus` file.
        #[arg(long)]
        base: PathBuf,
        /// Base family id to require (optional).
        #[arg(long)]
        arch: Option<String>,
        /// Cap of ||(alpha/r)·B·A|| / ||W|| per target (default 0.05).
        #[arg(long)]
        max_rel_norm: Option<f64>,
        /// Largest accepted file in MiB (default 256).
        #[arg(long)]
        max_mib: Option<u64>,
        /// Refuse files without a post-quantum (ML-DSA-65) signature, i.e. format v1 (`pq_required`).
        /// The key may be any; name the accepted ones with `--trusted-pq-key`. `NEXUS_REQUIRE_PQ=1` does the same
        /// for every command.
        #[arg(long)]
        require_pq: bool,
        /// Accept only files signed with this ML-DSA-65 key: its SHA-256, 64 lowercase hex characters, printed as
        /// `pq_key_sha256` by `update inspect`. Can be given more than once; implies `--require-pq`.
        #[arg(long = "trusted-pq-key", value_name = "SHA256")]
        trusted_pq_keys: Vec<String>,
    },
    /// Robustly combine the verified `.nxu` updates in a folder into one new
    /// signed `.nxu` for the same base. Files that fail the
    /// verifier are listed with their reason and never used.
    Aggregate {
        /// Folder of received `.nxu` files (untrusted; only `*.nxu` regular files are read).
        #[arg(long)]
        inbox: PathBuf,
        /// Base model every update must be for: a single-file `.safetensors` or a `.nexus` file.
        #[arg(long)]
        base: PathBuf,
        /// Output `.nxu` path (must not exist).
        #[arg(long)]
        out: PathBuf,
        /// Base family id written into the manifest and required of inputs.
        #[arg(long)]
        arch: String,
        /// trimmed-mean (default), median or multi-krum.
        #[arg(long, default_value = "trimmed-mean")]
        method: String,
        /// Fraction trimmed from each end per coordinate (trimmed-mean; 0 to below 0.5).
        #[arg(long, default_value_t = 0.2)]
        trim: f64,
        /// Bad updates Multi-Krum assumes (needs at least 2f+3 updates).
        #[arg(long, default_value_t = 1)]
        krum_f: usize,
        /// Rank of the output adapter (1-64).
        #[arg(long, default_value_t = 8)]
        rank: usize,
        /// Fewest updates that must count (at least 3).
        #[arg(long, default_value_t = 3)]
        min_updates: usize,
        /// The node's own trusted `.nxu` (FLTrust weighting): updates pointing away from it count for nothing.
        #[arg(long)]
        reference: Option<PathBuf>,
        /// Verifier cap of ||(alpha/r)·B·A|| / ||W|| for inputs and output (default 0.05).
        #[arg(long)]
        max_rel_norm: Option<f64>,
        /// Most `.nxu` files read from the inbox (1-4096).
        #[arg(long, default_value_t = 256)]
        max_files: usize,
        /// Largest accepted input file in MiB (default 256).
        #[arg(long)]
        max_mib: Option<u64>,
        /// Signing key file (default: NEXUS_UPDATE_KEY or the per-user key).
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// Re-run the training an update claims and check it gives the same adapter bytes (native LoRA
    /// training is bit-reproducible). Needs the exact base and data file and the
    /// original settings; rank, alpha, steps and number format are read from the update. Exit code 1 when the bytes
    /// differ or the update cannot be replayed (DP updates never can: their noise is unrecoverable by design).
    Replay {
        /// The `.nxu` file to check (untrusted).
        file: PathBuf,
        /// The base model the update claims (`.nexus` or GGUF); its SHA-256 must match the update's base.
        #[arg(long)]
        model: PathBuf,
        /// The JSONL training data the update claims to come from.
        #[arg(long)]
        data: PathBuf,
        /// AdamW learning rate used for the original run (a number; `auto` runs cannot be replayed).
        #[arg(long, default_value_t = 1e-3)]
        lr: f64,
        /// Batch size used for the original run.
        #[arg(long, default_value_t = 4)]
        batch: usize,
        /// Seed of the adapter initialisation used for the original run.
        #[arg(long, default_value_t = 1)]
        seed: u64,
        /// Projections adapted in the original run (repeatable; default: the trainer's default roles).
        #[arg(long = "role")]
        roles: Vec<String>,
        /// Slice-swept training (gives the same bytes as resident; only memory use differs).
        #[arg(long, default_value_t = false)]
        sweep: bool,
        /// Memory budget for the base weights in MiB.
        #[arg(long)]
        max_resident_mb: Option<u64>,
        /// Largest accepted update file in MiB (default 256).
        #[arg(long)]
        max_mib: Option<u64>,
        /// Signed replay receipt written by `train-lora --receipt` (untrusted): its settings replace --lr, --batch,
        /// --seed and --role, and the data must have the SHA-256 it names.
        #[arg(long)]
        receipt: Option<PathBuf>,
    },
    /// Check structure, canonical form, signature, validity and body hash
    /// without a base model, then print the manifest.
    Inspect {
        /// The `.nxu` file (untrusted).
        file: PathBuf,
        /// Largest accepted file in MiB (default 256).
        #[arg(long)]
        max_mib: Option<u64>,
    },
    /// Losslessly compress a signed `.nxu` into a `.nxz` for the
    /// network: byte-shuffle + DEFLATE, or a round delta against a
    /// previous update the receiver already holds. One pass; a second pass
    /// gains nothing.
    Pack {
        /// The `.nxu` file; its signature is checked before packing.
        file: PathBuf,
        /// Output `.nxz` path (must not exist).
        #[arg(long)]
        out: PathBuf,
        /// Shuffle stride in bytes: 2 for BF16/F16 tensors (default), 4 for F32, 1 for none.
        #[arg(long, default_value_t = 2)]
        stride: u8,
        /// Previous `.nxu` (same signer, earlier round) to send only the XOR difference.
        #[arg(long)]
        against: Option<PathBuf>,
        /// Largest accepted file in MiB (default 256).
        #[arg(long)]
        max_mib: Option<u64>,
    },
    /// Decompress a received `.nxz` back into the exact `.nxu` bytes. The
    /// declared size is capped before decoding, the SHA-256 must match, and the
    /// result must pass the signature check before it is written.
    Unpack {
        /// The `.nxz` file (untrusted).
        file: PathBuf,
        /// Output `.nxu` path (must not exist).
        #[arg(long)]
        out: PathBuf,
        /// The previous `.nxu` a round delta refers to (its hash must match the header).
        #[arg(long)]
        against: Option<PathBuf>,
        /// Largest accepted file and decoded size in MiB (default 256).
        #[arg(long)]
        max_mib: Option<u64>,
    },
}

/// The free-space floor of the growth limits (policy file, then `NEXUS_GROWTH_MIN_FREE_GIB`) for a command that
/// writes `bytes` to `out`.
///
/// Errors start with `disk-floor:`. A limits file that is broken, or a drive whose free space cannot be read while a
/// floor is set, refuses the write (fail closed, CWE-636). A floor of 0 only asks that the file itself fits.
///
/// # Security
/// CWE-400, NIST SC-5: a command cannot fill the drive past what the person keeps free. `write_update_file` checks a
/// floor only inside a job's write scope, which no command of the line opens.
fn check_update_floor(out: &std::path::Path, bytes: u64) -> Result<(), String> {
    use nexus_runtime::growth_limits as gl;
    let (limits, _) = gl::resolve(None, &Default::default())?;
    // The folder of the output may not be there yet (`train-lora` makes it later), so the drive is asked about its
    // nearest folder that is.
    let mut dir = gl::volume_probe_dir(out);
    while !dir.exists() {
        match dir.parent().filter(|p| !p.as_os_str().is_empty()) {
            Some(p) => dir = p.to_path_buf(),
            None => dir = ".".into(),
        }
    }
    limits
        .check_free(bytes, gl::free_disk_bytes(&dir))
        .map_err(|e| {
            format!(
                "disk-floor: {}",
                e.replacen("growth refused", "update refused", 1)
            )
        })
}

/// Writes the output of a command that makes an update file, after [`check_update_floor`]: a refusal leaves no file.
fn write_update_output(out: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    check_update_floor(out, bytes.len() as u64)?;
    nexus_runtime::nxu::write_update_file(out, bytes)
}

/// Runs one `update` action. Prints JSON on stdout; a refusal is an error so
/// the exit code is 1.
///
/// SECURITY: every input file is untrusted and goes through the size-capped,
/// symlink-refusing reader and the fail-closed verifier in `nxu.rs`; output
/// strings carry reason codes, never file contents (CWE-209).
fn run_update(action: UpdateAction) -> Result<(), String> {
    use nexus_runtime::nxu;
    let cap = |mib: Option<u64>| -> Result<u64, String> {
        match mib {
            None => Ok(nxu::DEFAULT_MAX_UPDATE_BYTES),
            Some(m) if (1..=4096).contains(&m) => Ok(m * 1024 * 1024),
            Some(_) => Err("--max-mib must be between 1 and 4096".into()),
        }
    };
    match action {
        UpdateAction::Sign {
            adapter,
            base,
            out,
            arch,
            alpha,
            rows,
            steps,
            dp_epsilon,
            clip_norm,
            parent,
            lifetime_days,
            key,
            classical,
        } => {
            // SECURITY: range-check every number before converting to the
            // manifest's integer fields (CWE-20, CWE-681).
            let milli = |v: f64, max: f64, what: &str| -> Result<u64, String> {
                if v.is_finite() && v >= 0.0 && v <= max {
                    Ok((v * 1000.0).round() as u64)
                } else {
                    Err(format!("{what} must be a number between 0 and {max}"))
                }
            };
            let alpha_milli = milli(alpha, 1000.0, "--alpha")?;
            if alpha_milli == 0 {
                return Err("--alpha must be above 0".into());
            }
            if !(1..=30).contains(&lifetime_days) {
                return Err("--lifetime-days must be between 1 and 30".into());
            }
            let st = nxu::SafetensorsBase::open(&base, None, Some(arch.clone()))
                .map_err(|e| e.to_string())?;
            use nxu::BaseView;
            let tensors = nxu::read_adapter(&adapter)?;
            let key_path = key
                .or_else(nxu::default_key_path)
                .ok_or("no key location: pass --key or set NEXUS_UPDATE_KEY")?;
            // NTI-91: hybrid (v2) by default; `--classical` keeps the Ed25519-only v1 format for old peers.
            let signing = if classical {
                nexus_runtime::media_signing::SigningKey::load_or_create_at(&key_path)?
            } else {
                nexus_runtime::nxu::load_update_key(&key_path)?
            };
            let req = nxu::SignRequest {
                base: nxu::BaseRef {
                    sha256: st.sha256().to_string(),
                    arch,
                    params: st.params().unwrap_or(0),
                },
                alpha_milli,
                parent,
                stats: nxu::Stats {
                    rows,
                    steps,
                    dp_epsilon_milli: dp_epsilon
                        .map(|e| milli(e, 1.0e6, "--dp-epsilon"))
                        .transpose()?,
                    clip_norm_milli: milli(clip_norm, 1.0e6, "--clip-norm")?,
                },
                issued_at: nxu::unix_now(),
                lifetime_s: lifetime_days * 86_400,
            };
            let bytes = nxu::build_update(&signing, &tensors, &req)?;
            // The signer checks its own output against the base before writing.
            let verified = nxu::verify(&bytes, &st, &nxu::VerifyPolicy::at(nxu::unix_now()))
                .map_err(|e| e.to_string())?;
            write_update_output(&out, &bytes)?;
            println!("{}", serde_json::to_string_pretty(&serde_json::json!({"ok": true, "written": out.display().to_string(), "update": verified})).unwrap_or_default());
            Ok(())
        }
        UpdateAction::Verify {
            file,
            base,
            arch,
            max_rel_norm,
            max_mib,
            require_pq,
            trusted_pq_keys,
        } => {
            let mut policy = nxu::VerifyPolicy::at(nxu::unix_now());
            // SECURITY: the option adds to `NEXUS_REQUIRE_PQ`; leaving it out never switches that off (CWE-757).
            policy.require_pq |= require_pq;
            if !trusted_pq_keys.is_empty() {
                // SECURITY: a mistyped digest is named as such; compared as it is, it would only look like a file
                // from a stranger (CWE-20).
                let hex64 = |k: &String| {
                    k.len() == 64
                        && k.bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                };
                if !trusted_pq_keys.iter().all(hex64) {
                    return Err("--trusted-pq-key needs the SHA-256 of an ML-DSA-65 public key: 64 lowercase hex characters, printed as pq_key_sha256 by `update inspect`".into());
                }
                policy.trusted_pq_keys = Some(trusted_pq_keys.into_iter().collect());
            }
            policy.max_update_bytes = cap(max_mib)?;
            if let Some(r) = max_rel_norm {
                if !(r.is_finite() && r > 0.0 && r <= 1.0) {
                    return Err("--max-rel-norm must be above 0 and at most 1".into());
                }
                policy.max_rel_norm = r;
            }
            let res = nxu::read_update_file(&file, policy.max_update_bytes).and_then(|bytes| {
                // A `.nexus` base (NT-14: the 671B DeepSeek-V3 adapter was trained on one) is read through the same
                // bounds-checked loader the runtime uses; anything else must be a single-file `.safetensors`.
                let is_nexus = base
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("nexus"));
                if is_nexus {
                    use nexus_runtime::lora_overlay::{file_sha256, NexusBase};
                    let nf = nexus_ollama::NexusFile::open(&base)
                        .map_err(|_| nxu::Refusal::BaseUnreadable)?;
                    let sha = file_sha256(&base).map_err(|_| nxu::Refusal::BaseUnreadable)?;
                    let nb = NexusBase::new(&nf, sha);
                    // SECURITY: `--arch` must agree with the family the trusted base records; a mismatch is
                    // refused rather than ignored, so the flag never silently stops checking (fail closed).
                    if arch.as_deref().is_some_and(|a| a != nb.arch_id()) {
                        return Err(nxu::Refusal::WrongBase);
                    }
                    nxu::verify(&bytes, &nb, &policy)
                } else {
                    let st = nxu::SafetensorsBase::open(&base, None, arch)?;
                    nxu::verify(&bytes, &st, &policy)
                }
            });
            match res {
                Ok(v) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({"ok": true, "update": v}))
                            .unwrap_or_default()
                    );
                    Ok(())
                }
                Err(r) => {
                    println!("{}", serde_json::json!({"ok": false, "refusal": r.code()}));
                    Err(r.to_string())
                }
            }
        }
        UpdateAction::Aggregate {
            inbox,
            base,
            out,
            arch,
            method,
            trim,
            krum_f,
            rank,
            min_updates,
            reference,
            max_rel_norm,
            max_files,
            max_mib,
            key,
        } => {
            use nexus_runtime::aggregate_job as aj;
            if !(1..=4096).contains(&max_files) {
                return Err("--max-files must be between 1 and 4096".into());
            }
            // SECURITY: one shared, allow-listed path for the command line and the runtime job: every input is
            // fully verified against the base, combined robustly, signed and re-verified (aggregate_job.rs).
            let settings = aj::AggregateSettings {
                method,
                trim,
                krum_f,
                rank,
                min_updates,
                max_rel_norm,
                max_update_bytes: cap(max_mib)?,
            };
            settings.validate()?;
            // A `.nexus` base (what `train-lora` makes updates for) is read through the runtime's own bounded loader,
            // as in `update verify`; anything else must be a single-file `.safetensors`.
            let nexus_file;
            let nexus_base;
            let st_base;
            let is_nexus = base
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("nexus"));
            let base_view: &dyn nxu::BaseView = if is_nexus {
                use nexus_runtime::lora_overlay::{file_sha256, NexusBase};
                let unreadable = || nxu::Refusal::BaseUnreadable.to_string();
                nexus_file = nexus_ollama::NexusFile::open(&base).map_err(|_| unreadable())?;
                let sha = file_sha256(&base).map_err(|_| unreadable())?;
                nexus_base = NexusBase::new(&nexus_file, sha);
                // SECURITY: `--arch` must agree with the family the trusted base records; a mismatch is refused
                // before any update is read (fail closed, CWE-345).
                if nexus_base.arch_id() != arch {
                    return Err(nxu::Refusal::WrongBase.to_string());
                }
                &nexus_base
            } else {
                st_base = nxu::SafetensorsBase::open(&base, None, Some(arch.clone()))
                    .map_err(|e| e.to_string())?;
                &st_base
            };
            // SECURITY: only `*.nxu` regular files directly in the folder, sorted, capped (CWE-22, CWE-59, CWE-400).
            let files = aj::inbox_files(&inbox, max_files)?;
            let labels: Vec<String> = files
                .iter()
                .map(|f| {
                    f.file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default()
                })
                .collect();
            let key_path = key
                .or_else(nxu::default_key_path)
                .ok_or("no key location: pass --key or set NEXUS_UPDATE_KEY")?;
            let signing = nexus_runtime::nxu::load_update_key(&key_path)?;
            let combined = aj::combine_updates(
                base_view,
                &arch,
                &files,
                &labels,
                reference.as_deref(),
                &settings,
                &signing,
            )?;
            write_update_output(&out, &combined.bytes)?;
            let mut report = combined.report;
            report["ok"] = serde_json::json!(true);
            report["written"] = serde_json::json!(out.display().to_string());
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_default()
            );
            Ok(())
        }
        UpdateAction::Pack {
            file,
            out,
            stride,
            against,
            max_mib,
        } => {
            use nexus_runtime::nxu_wire as wire;
            let max = cap(max_mib)?;
            let policy = nxu::VerifyPolicy {
                max_update_bytes: max,
                ..nxu::VerifyPolicy::at(nxu::unix_now())
            };
            // SECURITY: only a well-formed, correctly signed update is packed, so a
            // node never relays junk under its name (NIST SI-7).
            let bytes = nxu::read_update_file(&file, max).map_err(|e| e.to_string())?;
            let parsed = nxu::parse_and_authenticate(&bytes, &policy).map_err(|e| e.to_string())?;
            let prev = match &against {
                // The previous file only shapes the XOR; the receiver checks it by
                // its SHA-256, so it needs no signature check here.
                Some(p) => Some(nxu::read_update_file(p, max).map_err(|e| e.to_string())?),
                None => None,
            };
            let codec = if prev.is_some() {
                wire::Codec::DeltaShuffle { stride }
            } else {
                wire::Codec::Shuffle { stride }
            };
            let packed = wire::pack(&bytes, codec, prev.as_deref())?;
            write_update_output(&out, &packed)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "written": out.display().to_string(),
                    "update_id": parsed.update_id,
                    "codec": if prev.is_some() { "delta_shuffle_deflate" } else { "shuffle_deflate" },
                    "stride": stride,
                    "nxu_bytes": bytes.len(),
                    "nxz_bytes": packed.len(),
                    "ratio": bytes.len() as f64 / packed.len().max(1) as f64,
                }))
                .unwrap_or_default()
            );
            Ok(())
        }
        UpdateAction::Unpack {
            file,
            out,
            against,
            max_mib,
        } => {
            use nexus_runtime::nxu_wire as wire;
            let max = cap(max_mib)?;
            let policy = nxu::VerifyPolicy {
                max_update_bytes: max,
                ..nxu::VerifyPolicy::at(nxu::unix_now())
            };
            let res = (|| -> Result<(Vec<u8>, nxu::ParsedUpdate), String> {
                let z = nxu::read_update_file(&file, max)
                    .map_err(|_| wire::WireRefusal::Malformed.to_string())?;
                let prev = match &against {
                    Some(p) => Some(nxu::read_update_file(p, max).map_err(|e| e.to_string())?),
                    None => None,
                };
                // SECURITY: the header's size is capped before any decoding, the
                // output buffer is exactly that size (no bomb, CWE-409), and the
                // SHA-256 of the result must match (CWE-345).
                let bytes = wire::unpack(&z, max, |_| prev.clone()).map_err(|r| r.to_string())?;
                // SECURITY: the decoded bytes are still untrusted: structure and
                // signature are checked before anything is written (NIST SI-7).
                let parsed =
                    nxu::parse_and_authenticate(&bytes, &policy).map_err(|e| e.to_string())?;
                Ok((bytes, parsed))
            })();
            match res {
                Ok((bytes, parsed)) => {
                    write_update_output(&out, &bytes)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true,
                            "written": out.display().to_string(),
                            "update_id": parsed.update_id,
                            "nxu_bytes": bytes.len(),
                            "checked": "size cap, exact decoded length, SHA-256, structure, signature (NOT checked against a base: run `update verify`)",
                        }))
                        .unwrap_or_default()
                    );
                    Ok(())
                }
                Err(e) => {
                    println!("{}", serde_json::json!({"ok": false, "error": e}));
                    Err(e)
                }
            }
        }
        UpdateAction::Replay {
            file,
            model,
            data,
            lr,
            batch,
            seed,
            roles,
            sweep,
            max_resident_mb,
            max_mib,
            receipt,
        } => update_replay(
            &file,
            &model,
            &data,
            lr,
            batch,
            seed,
            roles,
            sweep,
            max_resident_mb,
            cap(max_mib)?,
            receipt.as_deref(),
        ),
        UpdateAction::Inspect { file, max_mib } => {
            let mut policy = nxu::VerifyPolicy::at(nxu::unix_now());
            policy.max_update_bytes = cap(max_mib)?;
            let res = nxu::read_update_file(&file, policy.max_update_bytes)
                .and_then(|bytes| nxu::parse_and_authenticate(&bytes, &policy));
            match res {
                Ok(p) => {
                    let tensors: serde_json::Map<String, serde_json::Value> = p
                        .tensors
                        .iter()
                        .map(|(n, t)| {
                            (
                                n.clone(),
                                serde_json::json!({"dtype": t.dtype.name(), "shape": t.shape}),
                            )
                        })
                        .collect();
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true,
                            "checked": "structure, canonical form, manifest, signature, validity, body hash (NOT checked against a base: use `update verify`)",
                            "update_id": p.update_id,
                            "key_id": p.key_id,
                            // NTI-91: ML-DSA-65 key id for v2 (hybrid) files, null for v1.
                            "pq_key_id": p.pq_key_id,
                            // The full digest of that key: what `--trusted-pq-key` and `trusted_pq_keys` compare.
                            "pq_key_sha256": p.pq_key_sha256(),
                            "manifest": p.manifest,
                            "tensors": tensors,
                        }))
                        .unwrap_or_default()
                    );
                    Ok(())
                }
                Err(r) => {
                    println!("{}", serde_json::json!({"ok": false, "refusal": r.code()}));
                    Err(r.to_string())
                }
            }
        }
    }
}

/// Verifies a signed `.nxu` LoRA update against `model_path` and installs it on `engine` (NRT-9).
///
/// # Security
/// The update is size-capped before reading and passes the full fail-closed `.nxu` verifier against this exact base
/// file (its SHA-256) before any value is used; refusals print only the reason code (CWE-345, CWE-347, CWE-209).
/// `nexus-runtime network-training`: the per-model network training switches and inbox counters (NT-08).
///
/// Security: the policy is validated before it is written (CWE-20) and written atomically; the status shows fixed
/// codes, counts and hex ids only (CWE-200).
fn run_network_training(
    policy: Option<PathBuf>,
    models_dir: &std::path::Path,
    action: NetworkTrainingAction,
) -> Result<(), String> {
    use nexus_runtime::network_training as nt;
    let path = policy
        .or_else(nt::default_policy_path)
        .ok_or("no policy location: pass --policy or set NEXUS_NETWORK_TRAINING")?;
    let mut p = nt::load_policy(&path)?;
    let out = match action {
        NetworkTrainingAction::Status => {
            let models: Vec<serde_json::Value> = p
                .models
                .iter()
                .map(|m| {
                    let inbox = nt::Inbox::open(models_dir, &m.model).and_then(|i| i.status_view(&p, nexus_runtime::nxu::unix_now()));
                    serde_json::json!({ "model": m.model, "enabled": m.enabled, "publish": m.publish, "inbox": inbox.ok() })
                })
                .collect();
            serde_json::json!({ "file": path.display().to_string(), "policy": p, "models": models })
        }
        NetworkTrainingAction::Enable { model, publish } => {
            nt::set_model(&mut p, &model, true, publish);
            nt::save_policy(&path, &p)?;
            serde_json::json!({ "model": model, "enabled": true, "publish": publish,
                "note": "the swarm must also be on with share_nxu (nexus-runtime swarm)" })
        }
        NetworkTrainingAction::Disable { model } => {
            nt::set_model(&mut p, &model, false, false);
            nt::save_policy(&path, &p)?;
            serde_json::json!({ "model": model, "enabled": false })
        }
    };
    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    Ok(())
}

/// `nexus-runtime generations`: the stored adapter generations of the models `serve` can load (NT-05, CSH-60).
///
/// Security: model names go through the server's name check and its folder containment (CWE-22); an update is
/// fully verified against the exact model file before it is stored (CWE-345); the growth limits apply (CWE-400).
/// Output is JSON with fixed-format fields only.
fn run_generations(models_dir: &std::path::Path, action: GenerationsAction) -> Result<(), String> {
    use nexus_runtime::adapter_generations::{Source, Store};
    let store = Store::for_models_dir(models_dir);
    let print = |v: serde_json::Value| {
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        Ok(())
    };
    match action {
        GenerationsAction::List => print(serde_json::json!({ "models": store.models() })),
        GenerationsAction::Add {
            model,
            file,
            enable,
        } => {
            use nexus_runtime::lora_overlay::NexusBase;
            use nexus_runtime::nxu;
            let clean =
                nexus_runtime::server::validate_model_name(&model).map_err(|e| e.to_string())?;
            // Any model `serve` can load, also a GGUF or Ollama model (CSH-60).
            let served = nexus_runtime::served_model::ServedModel::find(models_dir, &clean)
                .map_err(|e| e.to_string())?;
            let (limits, _) = nexus_runtime::growth_limits::resolve(None, &Default::default())?;
            let bytes = nxu::read_update_file(&file, nxu::DEFAULT_MAX_UPDATE_BYTES)
                .map_err(|r| r.code().to_string())?;
            let file = served.open(models_dir).map_err(|e| e.to_string())?;
            let base = NexusBase::new(&file, served.identity(models_dir)?);
            let g = store.add(
                &clean,
                &base,
                &bytes,
                Source::File,
                enable,
                &limits,
                nxu::unix_now(),
            )?;
            print(serde_json::json!({ "added": g, "enabled": enable }))
        }
        GenerationsAction::Enable { model, update_id } => {
            let id = store.set_active(&model, Some(&update_id))?;
            print(
                serde_json::json!({ "model": model, "enabled": id, "note": "applied the next time serve loads the model; a running server: POST /v1/nexus/adapters/generations" }),
            )
        }
        GenerationsAction::Disable { model } => {
            store.set_active(&model, None)?;
            print(serde_json::json!({ "model": model, "enabled": null }))
        }
        GenerationsAction::Delete { model, update_id } => {
            let id = store.delete(&model, &update_id)?;
            print(serde_json::json!({ "model": model, "deleted": id }))
        }
        GenerationsAction::Chain { model, update_id } => {
            print(serde_json::json!({ "model": model, "chain": store.chain(&model, &update_id)? }))
        }
    }
}

fn install_adapter(
    engine: &NexusEngine,
    model_path: &std::path::Path,
    adapter: &std::path::Path,
) -> nexus_runtime::Result<()> {
    use nexus_runtime::lora_overlay::{file_sha256, LoraOverlay, NexusBase};
    use nexus_runtime::nxu;
    let policy = nxu::VerifyPolicy::at(nxu::unix_now());
    let bytes = nxu::read_update_file(adapter, policy.max_update_bytes).map_err(|r| {
        nexus_runtime::RuntimeError::Security(format!("adapter update refused: {}", r.code()))
    })?;
    let base = NexusBase::new(engine.file(), file_sha256(model_path)?);
    let overlay = LoraOverlay::from_nxu(&bytes, &base, &policy)?;
    eprintln!(
        "[nexus-runtime] adapter installed: {} projections, update {}",
        overlay.len(),
        overlay.update_id.as_deref().unwrap_or("-")
    );
    engine.set_adapter(Some(overlay));
    Ok(())
}

/// `train-lora`: native LoRA training on a `.nexus` model, written as a signed `.nxu` update (NRT-9).
#[allow(clippy::too_many_arguments)]
/// `train-lora --lr auto` settings: where the profile is, and which settings the user fixed themselves.
struct AutoTune {
    profile: Option<PathBuf>,
    rank_given: bool,
    alpha_given: bool,
}

/// `update replay` (NT-16): re-trains what `file` claims and compares the adapter bytes.
///
/// Steps: authenticate the update (signature, validity, body hash); refuse a DP update (its noise came from the OS
/// CSPRNG and cannot be reproduced, by design); check the model's SHA-256 equals the update's base; re-run
/// [`train_lora_command`] with the update's rank, alpha, steps and number format into a fresh private temp folder
/// with a throw-away key; compare the two `body_sha256` values (they cover every tensor byte, not the signer or
/// times). Prints one JSON line `{"replay": {...}}` after the trainer's own report.
///
/// # Security
/// The update is fully authenticated before any training starts and the base hash is checked first, so a forged or
/// mismatched file costs no compute (CWE-345, CWE-400). The temp folder is created owner-only and removed afterwards;
/// the throw-away key never signs anything that leaves it. Counts are range-checked by the trainer (CWE-20).
#[allow(clippy::too_many_arguments)]
fn update_replay(
    file: &std::path::Path,
    model: &std::path::Path,
    data: &std::path::Path,
    lr: f64,
    batch: usize,
    seed: u64,
    roles: Vec<String>,
    sweep: bool,
    max_resident_mb: Option<u64>,
    max_bytes: u64,
    receipt: Option<&std::path::Path>,
) -> Result<(), String> {
    use nexus_runtime::nxu;
    let mut policy = nxu::VerifyPolicy::at(nxu::unix_now());
    policy.max_update_bytes = max_bytes;
    let bytes = nxu::read_update_file(file, max_bytes).map_err(|r| r.to_string())?;
    let claimed = nxu::parse_and_authenticate(&bytes, &policy).map_err(|r| r.to_string())?;
    let m = &claimed.manifest;
    if m.stats.dp_epsilon_milli.is_some() {
        return Err("this update was trained with differential privacy; its noise cannot be replayed (by design)".into());
    }
    let sha = nexus_runtime::lora_overlay::file_sha256(model)
        .map_err(|_| "the model could not be read".to_string())?;
    if sha != m.base.sha256 {
        return Err(
            "the model is not the base this update was trained on (SHA-256 differs)".into(),
        );
    }
    let (mut lr, mut batch, mut seed, mut roles) = (lr, batch, seed, roles);
    let mut receipt_dtype = None;
    if let Some(r) = receipt {
        use std::io::Read as _;
        // SECURITY: read at most the cap plus one byte, so an oversize file is refused without reading it all (CWE-400).
        let mut text = String::new();
        std::fs::File::open(r)
            .map_err(|_| "the receipt could not be opened".to_string())?
            .take(nexus_runtime::replay_receipt::MAX_RECEIPT_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|_| "the receipt is not UTF-8 text".to_string())?;
        let rs = nexus_runtime::replay_receipt::parse_and_check(&text, m)?;
        let data_sha = nexus_runtime::lora_overlay::file_sha256(data)
            .map_err(|_| "the data could not be read".to_string())?;
        if data_sha != rs.data_sha256 {
            return Err("the data is not the data the receipt names (SHA-256 differs)".into());
        }
        let media_sha =
            nexus_runtime::lora_train::dataset_media_sha256(data).map_err(|e| e.to_string())?;
        if media_sha != rs.media_sha256 {
            return Err(
                "the pictures or audio are not the ones the receipt names (SHA-256 differs)".into(),
            );
        }
        (lr, batch, seed, roles) = (rs.lr, rs.batch, rs.seed, rs.roles);
        receipt_dtype = Some(rs.export_dtype);
    }
    let dtypes: std::collections::BTreeSet<&str> =
        claimed.tensors.values().map(|t| t.dtype.name()).collect();
    let export = match dtypes.iter().next() {
        Some(d) if dtypes.len() == 1 => d.to_ascii_lowercase(),
        _ => return Err("the update mixes number formats; it was not made by train-lora".into()),
    };
    if receipt_dtype.is_some_and(|d| d != export) {
        return Err("the receipt's number format differs from the update's tensors".into());
    }
    let steps =
        usize::try_from(m.stats.steps).map_err(|_| "step count out of range".to_string())?;
    let mut cfg = nexus_runtime::lora_train::LoraConfig {
        rank: usize::try_from(m.rank).map_err(|_| "rank out of range".to_string())?,
        alpha: m.alpha_milli as f32 / 1000.0,
        lr,
        seed,
        ..Default::default()
    };
    if !roles.is_empty() {
        cfg.roles = roles;
    }
    // SECURITY: a fresh folder under the system temp dir, created owner-only by the key loader (0700), removed after.
    let dir = std::env::temp_dir().join(format!(
        "nexus-replay-{}-{}",
        std::process::id(),
        nxu::unix_now()
    ));
    let key = dir.join("throwaway-key.pk8");
    let out = dir.join("replay.nxu");
    let res = train_lora_command(
        model,
        data,
        None,
        &out,
        cfg,
        steps,
        batch,
        Some(key),
        1,
        sweep,
        max_resident_mb,
        &export,
        None,
        None,
        None,
    )
    .map_err(|e| e.to_string())
    .and_then(|_| {
        let rb = nxu::read_update_file(&out, max_bytes).map_err(|r| r.to_string())?;
        nxu::parse_and_authenticate(&rb, &nxu::VerifyPolicy::at(nxu::unix_now()))
            .map_err(|r| r.to_string())
    });
    let _ = std::fs::remove_dir_all(&dir);
    let replayed = res?;
    let same =
        replayed.manifest.body_sha256 == m.body_sha256 && replayed.manifest.targets == m.targets;
    println!(
        "{}",
        serde_json::json!({"replay": {
            "ok": same,
            "update_id": claimed.update_id,
            "claimed_body_sha256": m.body_sha256,
            "replayed_body_sha256": replayed.manifest.body_sha256,
            "steps": steps, "rank": m.rank, "export_dtype": export,
        }})
    );
    if same {
        Ok(())
    } else {
        Err("replay gave different adapter bytes: the update does not match this data and these settings".into())
    }
}

#[allow(clippy::too_many_arguments)] // one flag per CLI option of `train-lora`
fn train_lora_command(
    model: &std::path::Path,
    data: &std::path::Path,
    eval: Option<&std::path::Path>,
    out: &std::path::Path,
    cfg: nexus_runtime::lora_train::LoraConfig,
    steps: usize,
    batch: usize,
    key: Option<PathBuf>,
    lifetime_hours: i64,
    sweep: bool,
    max_resident_mb: Option<u64>,
    export_dtype: &str,
    auto: Option<AutoTune>,
    dp: Option<(nexus_runtime::dp::DpParams, f64, Option<PathBuf>)>,
    receipt: Option<&std::path::Path>,
) -> nexus_runtime::Result<()> {
    use nexus_runtime::lora_overlay::{file_sha256, NexusBase};
    use nexus_runtime::lora_train::{
        anon_rss_bytes, load_jsonl_examples, peak_rss_bytes, resident_bytes_estimate,
        swept_bytes_estimate, LoraTrainer, TrainMode, MAX_TRAIN_STEPS,
    };
    use nexus_runtime::nxu;
    use nexus_runtime::RuntimeError;
    // SECURITY: every count is range-checked before work starts (CWE-400, CWE-20).
    if steps == 0 || steps > MAX_TRAIN_STEPS {
        return Err(RuntimeError::InvalidInput(format!(
            "steps must be 1..={MAX_TRAIN_STEPS}"
        )));
    }
    if batch == 0 || batch > 64 {
        return Err(RuntimeError::InvalidInput("batch must be 1..=64".into()));
    }
    if !(1..=720).contains(&lifetime_hours) {
        return Err(RuntimeError::InvalidInput(
            "lifetime must be 1..=720 hours".into(),
        ));
    }
    // SECURITY: DP ranges are allow-listed before any weight is read (CWE-20).
    if let Some((d, _, _)) = &dp {
        d.validate()
            .map_err(|e| RuntimeError::InvalidInput(e.into()))?;
        if auto.is_some() {
            return Err(RuntimeError::InvalidInput(
                "--dp-noise cannot be combined with --lr auto".into(),
            ));
        }
    }
    // SECURITY: never overwrite an existing file (write_update_file also refuses, CWE-59).
    if std::fs::symlink_metadata(out).is_ok() {
        return Err(RuntimeError::InvalidInput(
            "the output file already exists".into(),
        ));
    }
    // SECURITY: refuse before the hours of training when the drive is already at the floor (CWE-400); the write asks
    // again with the size of the file.
    check_update_floor(out, 0).map_err(RuntimeError::InvalidInput)?;
    if let Some(r) = receipt {
        // A DP run's noise comes from the OS CSPRNG and cannot be re-created, so a receipt would promise a replay
        // that can never match (NT-16).
        if dp.is_some() {
            return Err(RuntimeError::InvalidInput(
                "--receipt cannot be combined with --dp-noise (DP runs cannot be replayed)".into(),
            ));
        }
        if std::fs::symlink_metadata(r).is_ok() || r == out {
            return Err(RuntimeError::InvalidInput(
                "the receipt file already exists".into(),
            ));
        }
    }
    let mut cfg = cfg;
    let engine = NexusEngine::load(model, None)?;
    let train = load_jsonl_examples(&engine, data)?;
    let base_sha = file_sha256(model)?;
    // The relative-norm cap the finished update must meet (the verifier's), which the tuner plans under.
    let norm_cap = nxu::VerifyPolicy::at(nxu::unix_now()).max_rel_norm;
    // Per-model automatic settings: the profile of this exact base file (by digest) chooses rate, rank and alpha.
    let tuning = match &auto {
        Some(a) => {
            let path = match &a.profile {
                Some(p) => p.clone(),
                None => {
                    nexus_runtime::lora_tune::default_profile_path(&base_sha).ok_or_else(|| {
                        RuntimeError::InvalidInput(
                            "no configuration folder for the tuning profile: pass --tune-profile"
                                .into(),
                        )
                    })?
                }
            };
            let params_b =
                NexusBase::new(engine.file(), base_sha.clone()).param_count() as f64 / 1e9;
            let prof = nexus_runtime::lora_tune::load_profile(&path, &base_sha, params_b)?;
            let choice = prof.next(Some(steps as u64), norm_cap);
            cfg.lr = choice.lr;
            if !a.rank_given {
                cfg.rank = choice.rank;
            }
            if !a.alpha_given {
                cfg.alpha = choice.alpha as f32;
            }
            eprintln!(
                "[nexus-runtime] train-lora: auto settings ({} after {} earlier runs): lr {:.3e}, rank {}, alpha {}",
                choice.phase,
                prof.trials.len(),
                cfg.lr,
                cfg.rank,
                cfg.alpha
            );
            Some((path, prof, choice.phase))
        }
        None => None,
    };
    let held = match eval {
        Some(p) => load_jsonl_examples(&engine, p)?,
        None => Vec::new(),
    };
    let key_path = match key {
        Some(k) => k,
        None => nxu::default_key_path()
            .ok_or_else(|| RuntimeError::InvalidInput("no signing key path: pass --key".into()))?,
    };
    let signing = nexus_runtime::nxu::load_update_key(&key_path)
        .map_err(|_| RuntimeError::Security("signing key could not be loaded or created".into()))?;
    // NRT-10: choose how the base is held. SECURITY: the budget check happens before any weight is dequantised, so
    // a too-large model is refused instead of exhausting memory (CWE-400, CWE-770).
    let resident = resident_bytes_estimate(&engine);
    let swept = swept_bytes_estimate(&engine);
    let budget = max_resident_mb.map(|mb| mb.saturating_mul(1024 * 1024));
    // Without a budget, pick slice-swept mode when the resident estimate exceeds 3/4 of the memory available now.
    let auto_swept = budget.is_none()
        && nexus_runtime::lora_train::auto_resident_budget_bytes().is_some_and(|b| resident > b);
    let mode = if sweep || auto_swept || budget.is_some_and(|b| resident > b) {
        TrainMode::Swept
    } else {
        TrainMode::Resident
    };
    if mode == TrainMode::Swept && budget.is_some_and(|b| swept > b) {
        return Err(RuntimeError::Security(format!(
            "one layer plus the LM head needs about {} MiB, above --max-resident-mb",
            swept / (1024 * 1024)
        )));
    }
    eprintln!(
        "[nexus-runtime] train-lora: base weights need about {} MiB resident, {} MiB per swept layer + head; mode {:?}. \
         The training steps come on top and grow with the text length and --batch (the report has the measured peak).",
        resident / (1024 * 1024),
        swept / (1024 * 1024),
        mode
    );
    // Peak heap memory, sampled every 100 ms by a helper thread for the report (the mapped model file is left out:
    // the kernel can drop and re-read its pages, so it does not count against the budget).
    let peak_anon = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let sampling = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let sampler = {
        let (peak, on) = (peak_anon.clone(), sampling.clone());
        std::thread::spawn(move || {
            while on.load(std::sync::atomic::Ordering::Relaxed) {
                if let Some(b) = anon_rss_bytes() {
                    peak.fetch_max(b, std::sync::atomic::Ordering::Relaxed);
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        })
    };
    let mut tr = LoraTrainer::with_mode(&engine, cfg, mode)?;
    let mean_eval = |tr: &LoraTrainer<'_>| -> nexus_runtime::Result<Option<f64>> {
        if held.is_empty() {
            return Ok(None);
        }
        let losses = tr.eval_losses(&held)?;
        Ok(Some(losses.iter().sum::<f64>() / held.len() as f64))
    };
    let eval_before = mean_eval(&tr)?;
    // The tuner's score: held-out loss when given, else the mean loss of the first (up to) 8 training examples.
    let score_set: &[nexus_runtime::lora_train::TrainExample] = if held.is_empty() {
        &train[..train.len().min(8)]
    } else {
        &held
    };
    let score = |tr: &LoraTrainer<'_>| -> nexus_runtime::Result<f64> {
        Ok(tr.eval_losses(score_set)?.iter().sum::<f64>() / score_set.len().max(1) as f64)
    };
    let score_before = match (&tuning, eval_before) {
        (None, _) => f64::NAN,
        (Some(_), Some(v)) => v,
        (Some(_), None) => score(&tr)?,
    };
    // Records this run in the profile (every finished or diverged run; an interrupted process records nothing).
    let record = |tuning: &Option<(PathBuf, nexus_runtime::auto_tune::Profile, String)>,
                  tr: &LoraTrainer<'_>,
                  after: f64,
                  max_rel: f64|
     -> nexus_runtime::Result<()> {
        if let Some((path, prof, _)) = tuning {
            let mut prof = prof.clone();
            let c = tr.config();
            prof.record(nexus_runtime::lora_tune::trial_of_run(
                c.lr,
                c.rank,
                c.alpha as f64,
                tr.steps(),
                score_before,
                after,
                max_rel,
                norm_cap,
                nxu::unix_now(),
            ));
            nexus_runtime::lora_tune::save_profile(path, &prof)?;
        }
        Ok(())
    };
    eprintln!(
        "[nexus-runtime] train-lora: {} examples, {} held out, {} trainable parameters, eval loss before {:?}",
        train.len(),
        held.len(),
        tr.trainable_params(),
        eval_before
    );
    // SECURITY: with DP each batch is Poisson-sampled from the OS CSPRNG and each example clipped before noise, so
    // the signed epsilon is what the accountant proves (NT-06).
    let (dp, mut ledger) = match dp {
        Some((p, max_eps, dir)) => {
            let d = nexus_runtime::lora_train::LoraDp::new(p, batch, train.len())?;
            // SECURITY: one privacy budget per data file (by content hash) across runs; refused before training.
            let dir = match dir {
                Some(p) => p,
                None => nexus_runtime::dp_ledger::default_dir().ok_or_else(|| {
                    RuntimeError::InvalidInput(
                        "no folder for the privacy ledger; pass --dp-ledger".into(),
                    )
                })?,
            };
            let sha = file_sha256(data)?;
            let l =
                nexus_runtime::dp_ledger::load(&dir, &sha).map_err(RuntimeError::InvalidInput)?;
            let run = nexus_runtime::dp::DpRun {
                q: d.q,
                sigma: p.noise_multiplier,
                steps: steps as u64,
            };
            let plan = nexus_runtime::dp_ledger::check(&l, run, p.delta, max_eps)
                .map_err(RuntimeError::InvalidInput)?;
            eprintln!(
                "[nexus-runtime] train-lora: privacy budget {:.2}; earlier runs on this data spent {:.2}, after this run {:.2}",
                plan.max_epsilon, plan.spent, plan.total
            );
            eprintln!(
                "[nexus-runtime] train-lora: {}",
                nexus_runtime::dp_ledger::LOSS_NOTE
            );
            // SECURITY: booked before the first step, so a run that is refused below (norm limit), fails or is
            // stopped still counts (NIST SP 800-226, CWE-636).
            let booking = nexus_runtime::dp_ledger::Booking::open(&dir, l, run)
                .map_err(RuntimeError::InvalidInput)?;
            (Some(d), Some((booking, plan)))
        }
        None => (None, None),
    };
    // The largest relative weight change of the adapter as it is now, measured by the verifier itself with its limit
    // lifted. Nothing is written from this.
    let measure_norm = |tr: &LoraTrainer<'_>| -> nexus_runtime::Result<f64> {
        let base = NexusBase::new(engine.file(), base_sha.clone());
        let req = nxu::SignRequest {
            base: nxu::BaseRef {
                sha256: nxu::BaseView::sha256(&base).to_string(),
                arch: base.arch_id().to_string(),
                params: base.param_count(),
            },
            alpha_milli: (tr.config().alpha as f64 * 1000.0).round() as u64,
            parent: None,
            stats: nxu::Stats {
                rows: tr.rows(),
                steps: tr.steps(),
                dp_epsilon_milli: None,
                clip_norm_milli: 0,
            },
            issued_at: nxu::unix_now(),
            lifetime_s: 3600,
        };
        let bytes = nxu::build_update(&signing, &tr.adapter_tensors()?, &req)
            .map_err(RuntimeError::InvalidInput)?;
        let mut open = nxu::VerifyPolicy::at(nxu::unix_now());
        open.max_rel_norm = f64::MAX;
        Ok(match nxu::verify(&bytes, &base, &open) {
            Ok(v) => v.rel_norms.values().fold(0f64, |m, x| m.max(*x)),
            // Any other refusal is reported by the check on the finished update.
            Err(_) => 0.0,
        })
    };
    let t0 = std::time::Instant::now();
    let mut losses = Vec::with_capacity(steps);
    for step in 0..steps {
        if let Some(d) = &dp {
            if let Some((booking, _)) = ledger.as_mut() {
                booking.step_starts();
            }
            // An empty Poisson batch still takes the noisy step (the accountant counts it); it has no loss.
            match d.step(&mut tr, &train)? {
                Some(loss) => {
                    losses.push(loss);
                    eprintln!(
                        "[nexus-runtime] step {} dp loss {loss:.4} ({:.1} s)",
                        step + 1,
                        t0.elapsed().as_secs_f64()
                    );
                }
                None => eprintln!("[nexus-runtime] step {} dp (empty sample)", step + 1),
            }
            continue;
        }
        let b: Vec<_> = (0..batch)
            .map(|i| train[(step * batch + i) % train.len()].clone())
            .collect();
        let loss = match tr.step(&b) {
            Ok(l) => l,
            Err(e) => {
                // A diverged run is the tuner's most useful signal: it lowers the rate ceiling.
                if e.to_string().contains("not finite") {
                    record(&tuning, &tr, f64::NAN, 0.0)?;
                }
                return Err(e);
            }
        };
        losses.push(loss);
        eprintln!(
            "[nexus-runtime] step {} loss {loss:.4} ({:.1} s)",
            step + 1,
            t0.elapsed().as_secs_f64()
        );
        // Looked at after 1, 2, 4, 8, ... steps: a rate that is too high ends the run early, not after the last step.
        let done = step + 1;
        if done < steps && done.is_power_of_two() {
            let rel = measure_norm(&tr)?;
            if rel > norm_cap {
                record(&tuning, &tr, loss, rel)?;
                let lr = tr.config().lr;
                return Err(RuntimeError::InvalidInput(format!(
                    "norm_too_large after {done} of {steps} steps: the update already changes a weight matrix by {rel:.2} \
                     of its size (the limit is {norm_cap:.2}), so it would be refused. Use a lower --lr (about {:.1e} for \
                     {steps} steps) or fewer --steps; --lr auto finds a rate by itself",
                    lr * (norm_cap * 0.7 / rel) * (done as f64 / steps as f64)
                )));
            }
        }
    }
    let eval_after = mean_eval(&tr)?;
    let score_after = match (&tuning, eval_after) {
        (None, _) => f64::NAN,
        (Some(_), Some(v)) => v,
        (Some(_), None) => score(&tr)?,
    };
    sampling.store(false, std::sync::atomic::Ordering::Relaxed);
    let _ = sampler.join();
    let dt = match export_dtype {
        "f32" => nexus_runtime::native_io::Dt::F32,
        "f16" => nexus_runtime::native_io::Dt::F16,
        _ => nexus_runtime::native_io::Dt::Bf16,
    };
    let tensors = tr.adapter_tensors_as(dt)?;
    let base = NexusBase::new(engine.file(), base_sha.clone());
    // The DP claim covers the steps actually taken; without DP the update claims none.
    let (dp_epsilon_milli, clip_norm_milli) = match &dp {
        Some(d) => {
            let (e, c) = d.claim(tr.steps())?;
            (Some(e), c)
        }
        None => (None, 0),
    };
    let req = nxu::SignRequest {
        base: nxu::BaseRef {
            sha256: nxu::BaseView::sha256(&base).to_string(),
            arch: base.arch_id().to_string(),
            params: base.param_count(),
        },
        alpha_milli: (tr.config().alpha as f64 * 1000.0).round() as u64,
        parent: None,
        stats: nxu::Stats {
            rows: tr.rows(),
            steps: tr.steps(),
            dp_epsilon_milli,
            clip_norm_milli,
        },
        issued_at: nxu::unix_now(),
        lifetime_s: lifetime_hours * 3600,
    };
    let bytes = nxu::build_update(&signing, &tensors, &req).map_err(RuntimeError::InvalidInput)?;
    if tuning.is_some() {
        // Measure the relative weight change with the cap lifted, so the tuner learns it even when the real check
        // below refuses the update. Nothing is written from this pass.
        let mut measure = nxu::VerifyPolicy::at(nxu::unix_now());
        measure.max_rel_norm = f64::MAX;
        let max_rel = match nxu::verify(&bytes, &base, &measure) {
            Ok(v) => v.rel_norms.values().fold(0f64, |m, x| m.max(*x)),
            Err(_) => f64::NAN,
        };
        record(&tuning, &tr, score_after, max_rel)?;
    }
    // The update must pass this node's own verifier before it is written (fail closed).
    let policy = nxu::VerifyPolicy::at(nxu::unix_now());
    let verified = nxu::verify(&bytes, &base, &policy).map_err(|r| {
        RuntimeError::Security(format!(
            "trained update refused by the verifier: {}",
            r.code()
        ))
    })?;
    write_update_output(out, &bytes).map_err(RuntimeError::InvalidInput)?;
    if let Some(r) = receipt {
        let settings = nexus_runtime::replay_receipt::ReplaySettings {
            data_sha256: file_sha256(data)?,
            media_sha256: nexus_runtime::lora_train::dataset_media_sha256(data)?,
            lr: tr.config().lr,
            batch,
            seed: tr.config().seed,
            roles: tr.config().roles.clone(),
            export_dtype: export_dtype.to_string(),
            runtime: env!("CARGO_PKG_VERSION").to_string(),
        };
        let text = nexus_runtime::replay_receipt::build(&signing, &verified.manifest, &settings)
            .map_err(RuntimeError::InvalidInput)?;
        // SECURITY: create_new never follows or replaces an existing path (CWE-59, CWE-367).
        use std::io::Write as _;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(r)
            .and_then(|mut f| f.write_all(text.as_bytes()).and_then(|_| f.sync_all()))
            .map_err(|_| {
                RuntimeError::InvalidInput("the receipt file could not be written".into())
            })?;
    }
    let max_rel = verified.rel_norms.values().fold(0f64, |m, v| m.max(*v));
    println!(
        "{}",
        serde_json::json!({
            "update_id": verified.update_id,
            "targets": verified.manifest.targets.len(),
            "rank": verified.manifest.rank,
            "steps": tr.steps(),
            "first_loss": losses.first(),
            "last_loss": losses.last(),
            "eval_loss_before": eval_before,
            "eval_loss_after": eval_after,
            "max_rel_norm": max_rel,
            "bytes": bytes.len(),
            "seconds": t0.elapsed().as_secs_f64(),
            "mode": format!("{mode:?}").to_lowercase(),
            "export_dtype": export_dtype,
            "resident_estimate_mb": resident / (1024 * 1024),
            "swept_estimate_mb": swept / (1024 * 1024),
            "peak_rss_mb": peak_rss_bytes().map(|b| b / (1024 * 1024)),
            "peak_heap_mb": peak_anon.load(std::sync::atomic::Ordering::Relaxed) / (1024 * 1024),
            "lr": tr.config().lr,
            "alpha": tr.config().alpha,
            "auto_tune": tuning.as_ref().map(|(_, p, phase)| serde_json::json!({
                "phase": phase,
                "earlier_runs": p.trials.len(),
                "score_before": score_before,
                "score_after": score_after,
            })),
            "dp": dp.as_ref().map(|d| serde_json::json!({
                "noise_multiplier": d.params.noise_multiplier,
                "clip_norm": d.params.clip_norm,
                "delta": d.params.delta,
                "sample_rate": d.q,
                "epsilon": d.epsilon(tr.steps()).ok(),
                "epsilon_total": ledger.as_ref().map(|(_, p)| p.total),
                "max_epsilon": ledger.as_ref().map(|(_, p)| p.max_epsilon),
                "loss_note": nexus_runtime::dp_ledger::LOSS_NOTE,
            })),
        })
    );
    Ok(())
}

/// DRV-15: files written while the returned value lives go through the drive write safeguards' defaults (free-space
/// floor, slowdown pause, throttle).
fn guarded_writes() -> nexus_runtime::Result<nexus_ollama::write_guard::WriteScope> {
    let guard = nexus_ollama::write_guard::WriteGuard::new(
        nexus_runtime::fourth_mode_safeguards::SafeguardPolicyRegistry::new().drive_write_config(),
    )
    .map_err(|_| {
        nexus_runtime::RuntimeError::InvalidInput("drive safeguard settings refused".into())
    })?;
    Ok(nexus_ollama::write_guard::enter_scope(std::sync::Arc::new(
        guard,
    )))
}

/// Prints a report as one JSON line.
fn print_json(v: &impl serde::Serialize) -> nexus_runtime::Result<()> {
    let line = serde_json::to_string(v).map_err(|_| {
        nexus_runtime::RuntimeError::Format("the result could not be encoded".into())
    })?;
    println!("{line}");
    Ok(())
}

fn main() -> ExitCode {
    // SECURITY (NTI-92): install the workspace aws-lc-rs TLS provider before any HTTPS/TLS client exists, so every
    // connection offers the hybrid X25519MLKEM768 group first (FIPS 203); reqwest has no ring fallback any more.
    nexus_tls::install_default_provider();
    // Mock audit MA-10: the S2 sandbox spawns this same binary as its pinned
    // converter with exactly `--sandboxed-converter-v1` (fixed argv, no paths).
    // SECURITY: this check runs before the async runtime exists, so the
    // sandboxed child starts no threads (its seccomp filter denies clone3) and
    // never reaches the server code; any other argv takes the normal path.
    let mut args = std::env::args_os();
    let _ = args.next();
    if let (Some(flag), None) = (args.next(), args.next()) {
        if flag == nexus_runtime::torch_convert::PROTOCOL_FLAG {
            return ExitCode::from(nexus_runtime::torch_convert::run_converter_main() as u8);
        }
        // CAP-410: the dream verifier child (same pre-runtime rule: no threads before its seccomp filter).
        if flag == nexus_runtime::dreaming::DREAM_VERIFY_FLAG {
            return ExitCode::from(nexus_runtime::dreaming::run_verify_main() as u8);
        }
    }
    // The CLI future (one arm per subcommand) is large in debug builds, and Windows gives the main thread only
    // 1 MiB of stack: debug `nexus-runtime.exe --help` overflowed it (PC run 2026-11-30, exit 0xC00000FD;
    // reproduced on Linux with `ulimit -s 1024`). The async runtime is therefore driven from a named thread with
    // an explicit stack, and the top-level future is boxed so its state lives on the heap.
    // SECURITY: a fixed, bounded stack size (no input-dependent sizing, CWE-770); a failure to start or a panic
    // on that thread ends the process with a failure code instead of continuing (fail closed).
    const CLI_STACK_BYTES: usize = 16 * 1024 * 1024;
    let worker = std::thread::Builder::new()
        .name("nexus-cli".into())
        .stack_size(CLI_STACK_BYTES)
        .spawn(|| {
            match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt.block_on(Box::pin(async_main())),
                Err(err) => {
                    eprintln!("error: the async runtime could not start: {err}");
                    ExitCode::FAILURE
                }
            }
        });
    match worker {
        Ok(handle) => handle.join().unwrap_or(ExitCode::FAILURE),
        Err(err) => {
            eprintln!("error: the command thread could not start: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn async_main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn dispatch(cli: Cli) -> nexus_runtime::Result<()> {
    match cli.command {
        Commands::Run {
            model,
            prompt,
            chat,
            max_tokens,
            temp,
            top_k,
            top_p,
            repetition_penalty,
            seed,
            stops,
            ram_budget_mb,
            gpu,
            include_prompt_token_ids,
            json,
            images,
            audios,
            adapter,
        } => {
            // SECURITY: the operator's licence rule (`NEXUS_LICENCE_ACCEPTED`, off when unset) is asked before the
            // model is opened, as in `serve` (LIC-6, NIST AC-3, CWE-863).
            nexus_runtime::licence_gate::enforce_named(&model)?;
            // SECURITY: the question passes the content check of the server before the model is loaded, and so does the
            // answer below. Without it, this command was a way around the locked child-safety rule (CWE-693).
            let text_gate =
                nexus_runtime::media_stream_gate::LocalTextGate::for_command(&model, "run-command");
            text_gate.check_prompt(&prompt)?;
            let engine = configure_gpu(NexusEngine::load(&model, ram_budget_mb)?, gpu)?;
            if let Some(path) = &adapter {
                install_adapter(&engine, &model, path)?;
            }
            // SECURITY: each picture is size-capped before it is read and decoded by the bounded PNG or JPEG decoder
            // (CWE-400, CWE-409); a decode error names no path (CWE-209).
            let mut pictures = Vec::with_capacity(images.len());
            for path in &images {
                let meta = std::fs::metadata(path)?;
                if meta.len() > 32 * 1024 * 1024 {
                    return Err(nexus_runtime::RuntimeError::InvalidInput(
                        "image file is larger than 32 MiB".into(),
                    ));
                }
                let bytes = std::fs::read(path)?;
                let img = nexus_runtime::image_codec::decode_image_rgb(&bytes).map_err(|e| {
                    nexus_runtime::RuntimeError::InvalidInput(format!(
                        "image could not be decoded: {e}"
                    ))
                })?;
                pictures.push((0usize, img));
            }
            // NRT-8: each clip is size-capped before it is read and decoded by the bounded WAV decoder (CWE-400); a
            // decode error names no path (CWE-209).
            let mut clips = Vec::with_capacity(audios.len());
            for path in &audios {
                if std::fs::metadata(path)?.len() > 64 * 1024 * 1024 {
                    return Err(nexus_runtime::RuntimeError::InvalidInput(
                        "audio file is larger than 64 MiB".into(),
                    ));
                }
                let pcm =
                    nexus_runtime::speech_asr_candle::decode_wav_to_mono_16k(&std::fs::read(path)?)
                        .map_err(|e| {
                            nexus_runtime::RuntimeError::InvalidInput(format!(
                                "audio could not be decoded: {e}"
                            ))
                        })?;
                clips.push((0usize, pcm.samples));
            }
            let chat = chat || !pictures.is_empty() || !clips.is_empty();
            let params = GenParams {
                max_tokens,
                temperature: temp,
                top_k,
                top_p,
                repetition_penalty,
                seed,
                stop_sequences: stops,
            };
            let messages = [ChatMessageInput {
                role: "user".to_string(),
                content: prompt.clone(),
            }];
            let prompt_token_ids = if include_prompt_token_ids {
                Some(if chat {
                    engine.chat_prompt_token_ids(&messages)?
                } else {
                    engine.prompt_token_ids(&prompt)?
                })
            } else {
                None
            };
            // Emit the diagnostic before prefill, so a later inference error or
            // panic does not erase the captured prompt. These IDs are sensitive.
            if let Some(ids) = prompt_token_ids.as_ref() {
                eprintln!(
                    "[nexus-runtime] prompt_token_ids={}",
                    serde_json::to_string(ids)?
                );
            }
            let result = if json {
                let res = if chat {
                    engine
                        .generate_chat_media(&messages, &pictures, &clips, &params, |_, _| true)?
                } else {
                    engine.generate(&prompt, &params, |_, _| true)?
                };
                // SECURITY: the whole answer is checked before any of it is printed.
                text_gate.check_output(&res.text)?;
                res
            } else {
                use nexus_runtime::media_stream_gate::Step;
                let mut stdout = io::stdout();
                // The answer is printed while it is written, a little behind the model, as in the streamed answers of
                // the server. SECURITY: a refusal stops it there; the part before it was allowed and is already on the
                // screen. `--json` prints nothing before the whole answer is checked.
                let mut stream = text_gate.stream();
                let mut refused = None;
                let mut write_piece = |_: u32, piece: &str| match stream.push(piece) {
                    Step::Release(text) => {
                        let _ = write!(stdout, "{text}");
                        let _ = stdout.flush();
                        true
                    }
                    Step::Block(reason) => {
                        refused = Some(reason);
                        false
                    }
                };
                let res = if chat {
                    engine.generate_chat_media(
                        &messages,
                        &pictures,
                        &clips,
                        &params,
                        &mut write_piece,
                    )?
                } else {
                    engine.generate(&prompt, &params, &mut write_piece)?
                };
                if refused.is_none() {
                    match stream.finish() {
                        Step::Release(text) => write!(stdout, "{text}")?,
                        Step::Block(reason) => refused = Some(reason),
                    }
                }
                writeln!(stdout)?;
                if let Some(reason) = refused {
                    return Err(nexus_runtime::RuntimeError::Security(reason));
                }
                res
            };

            if json {
                if let Some(ids) = prompt_token_ids {
                    let mut value = serde_json::to_value(&result)?;
                    value["prompt_token_ids"] = serde_json::json!(ids);
                    println!("{}", serde_json::to_string_pretty(&value)?);
                } else {
                    println!("{}", serde_json::to_string_pretty(&result)?);
                }
            } else {
                eprintln!(
                    "[nexus-runtime] prompt_tokens={} generated_tokens={} ttft_ms={:.2} tok/s={:.2} active_ratio={:.3} kv_bytes={} ssm_bytes={} simd={}",
                    result.prompt_tokens,
                    result.generated_tokens,
                    result.ttft_ms,
                    result.tokens_per_sec,
                    result.active_param_ratio,
                    result.kv_cache_bytes,
                    result.ssm_state_bytes,
                    engine.hardware().active_simd,
                );
                // NRT-4 diagnostics: per-part layer times when NEXUS_LAYER_PROFILE=1 (counters only, no data).
                if let Some(line) = nexus_runtime::engine::layer_profile::report() {
                    eprintln!("[nexus-runtime] {line}");
                }
                // NNS-9: elastic precision counters (numbers only, no weights or text), so timing runs can tell
                // hot, 2-bit sidecar and RAM-copy runs apart. Printed only when NEXUS_NNS_ELASTIC is on.
                if let Some(s) = engine.elastic_stats() {
                    eprintln!(
                        "[nexus-runtime] elastic hot_runs={} cold_runs={} sidecar_runs={} copies_built={} copies_evicted={} hot_experts={} released_bytes={} bits={}",
                        s.hot_runs, s.cold_runs, s.sidecar_runs, s.copies_built, s.copies_evicted, s.hot_experts, s.released_bytes, s.bits
                    );
                }
                // BSL-9: expert tier counters (numbers only) when NEXUS_EXPERT_TIER is on; the routing trace, if
                // any, is written out here.
                engine.flush_expert_trace();
                if let Some(s) = engine.expert_tier_stats() {
                    eprintln!(
                        "[nexus-runtime] expert_tier hits={} misses={} promotions={} demotions={} refused={} releases={} released_bytes={} seeded={} members={} slots={}",
                        s.hits, s.misses, s.promotions, s.demotions, s.refused, s.releases, s.released_bytes, s.seeded, s.members, s.slots
                    );
                }
                // BSL-13: route tail skip counters (numbers only) when NEXUS_ROUTE_TAIL_SKIP is on.
                if let Some(s) = engine.route_tail_stats() {
                    eprintln!(
                        "[nexus-runtime] route_tail entries={} checked={} missing={} dropped={}",
                        s.entries, s.checked, s.missing, s.dropped
                    );
                }
            }
            Ok(())
        }

        Commands::Distil {
            student,
            teacher,
            train,
            heldout,
            benchmark,
            out,
            report,
            mode,
            text,
            steps,
            batch,
            rank,
            alpha,
            lr,
            seed,
            top_k,
            max_seq,
            max_new,
            check_answers,
            key,
            lifetime_hours,
            max_resident_mb,
        } => {
            use nexus_distil::record::{Mode, Text};
            use nexus_runtime::distil_job::{DistilJob, DistilSettings};
            use nexus_runtime::RuntimeError;
            let bad = |e: String| RuntimeError::InvalidInput(e);
            // SECURITY: refused before the work, and the writer below refuses again (CWE-59).
            if report == out || std::fs::symlink_metadata(&report).is_ok() {
                return Err(bad("the report file already exists".into()));
            }
            let key = key
                .or_else(nexus_runtime::nxu::default_key_path)
                .ok_or_else(|| bad("no signing key path: pass --key".into()))?;
            // DRV-15: adapter and report are written under the drive write safeguards' defaults, like `train-lora`.
            let guard = nexus_ollama::write_guard::WriteGuard::new(
                nexus_runtime::fourth_mode_safeguards::SafeguardPolicyRegistry::new()
                    .drive_write_config(),
            )
            .map_err(|_| bad("drive safeguard settings refused".into()))?;
            let _scope = nexus_ollama::write_guard::enter_scope(std::sync::Arc::new(guard));
            let done = nexus_runtime::distil_job::distil_job(
                &DistilJob {
                    student: &student,
                    teacher: &teacher,
                    train: &train,
                    heldout: &heldout,
                    benchmark: benchmark.as_deref(),
                    out: &out,
                    key: &key,
                },
                &DistilSettings {
                    mode: match mode.as_str() {
                        "logits" => Some(Mode::Logits),
                        "answers" => Some(Mode::Answers),
                        _ => None,
                    },
                    text: if text == "reference" {
                        Text::Reference
                    } else {
                        Text::Teacher
                    },
                    steps,
                    batch,
                    rank,
                    alpha,
                    lr,
                    seed,
                    top_k,
                    max_seq,
                    max_new,
                    check_answers,
                    lifetime_hours,
                },
                max_resident_mb,
                &|| None,
                &|phase, n, of| {
                    if n % 10 == 0 || n == of {
                        eprintln!("[nexus-runtime] distil: {phase} {n}/{of}");
                    }
                },
            )
            .map_err(bad)?;
            let io = |_| bad("the report could not be written".into());
            let body = serde_json::to_vec_pretty(&done.run)
                .map_err(|_| RuntimeError::Format("the report could not be encoded".into()))?;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&report)
                .map_err(io)?;
            std::io::Write::write_all(&mut f, &body).map_err(io)?;
            println!(
                "{}",
                serde_json::to_string(&done)
                    .map_err(|_| RuntimeError::Format("the result could not be encoded".into()))?
            );
            Ok(())
        }

        Commands::DistilAuto {
            config,
            every_minutes,
            growth_limits,
        } => {
            let bad = nexus_runtime::RuntimeError::InvalidInput;
            loop {
                // Read again on every step, so the person can turn it off or change a limit while it waits.
                let c = nexus_runtime::distil_auto::load_config(&config).map_err(bad)?;
                let (limits, _) = nexus_runtime::growth_limits::resolve(
                    growth_limits.as_deref(),
                    &Default::default(),
                )
                .map_err(bad)?;
                let _scope = guarded_writes()?;
                let done = nexus_runtime::distil_auto::tick(
                    &c,
                    &limits,
                    nexus_runtime::passive_train::on_ac_power(),
                    &nexus_share::publish::now_utc,
                    &|| None,
                    &|phase, n, of| {
                        if n % 10 == 0 || n == of {
                            eprintln!("[nexus-runtime] distil-auto: {phase} {n}/{of}");
                        }
                    },
                )
                // SECURITY: an error ends the loop, so a broken setup cannot retrain or sign forever (CWE-400).
                .map_err(bad)?;
                print_json(&done)?;
                match every_minutes {
                    Some(m) => std::thread::sleep(std::time::Duration::from_secs(m * 60)),
                    None => return Ok(()),
                }
            }
        }

        Commands::LoraProvider {
            config,
            every_minutes,
            growth_limits,
        } => {
            use nexus_runtime::lora_provider::{load_config, tick, ServeLevel};
            let bad = nexus_runtime::RuntimeError::InvalidInput;
            // SECURITY: a configuration that is gone or broken counts as "off", also in the middle of a job (CWE-636).
            let still_on = || load_config(&config).is_ok_and(|c| c.level != ServeLevel::Off);
            loop {
                let c = load_config(&config).map_err(bad)?;
                let (limits, _) = nexus_runtime::growth_limits::resolve(
                    growth_limits.as_deref(),
                    &Default::default(),
                )
                .map_err(bad)?;
                let done = {
                    let _scope = guarded_writes()?;
                    tick(
                        &c,
                        &limits,
                        nexus_runtime::passive_train::on_ac_power(),
                        &nexus_share::publish::now_utc,
                        &still_on,
                        &|n, of, _| {
                            if n % 10 == 0 || n == of {
                                eprintln!("[nexus-runtime] lora-provider: step {n}/{of}");
                            }
                        },
                    )
                    // SECURITY: an error is a problem of this machine, never of a job, and ends the loop (CWE-400).
                    .map_err(bad)?
                };
                print_json(&done)?;
                match every_minutes {
                    Some(m) => std::thread::sleep(std::time::Duration::from_secs(m * 60)),
                    None => return Ok(()),
                }
            }
        }

        Commands::LoraAccept {
            job,
            from,
            model,
            data,
            heldout,
            ledger,
            key_dir,
            out,
            check_answers,
            max_new,
            max_resident_mb,
            pq,
        } => {
            use nexus_runtime::lora_requester::{accept, CheckSettings, Returned};
            let _scope = guarded_writes()?;
            let report = accept(
                &Returned {
                    job: &job,
                    from: &from,
                    model: &model,
                    data: &data,
                    heldout: &heldout,
                    ledger: &ledger,
                    keys: &key_dir,
                    out: &out,
                },
                &CheckSettings {
                    answers: check_answers as usize,
                    max_new: max_new as usize,
                    max_resident_mb,
                    pq,
                },
                &nexus_share::publish::now_utc(),
                &|| None,
            )
            .map_err(nexus_runtime::RuntimeError::InvalidInput)?;
            print_json(&report)
        }

        Commands::LoraCompare {
            first,
            first_adapter,
            second,
            second_adapter,
            ledger,
            key_dir,
            pq,
        } => {
            use nexus_runtime::lora_compare::{compare, Pair};
            let report = compare(
                &Pair {
                    first: (&first, &first_adapter),
                    second: (&second, &second_adapter),
                    ledger: &ledger,
                    keys: &key_dir,
                    pq,
                },
                &nexus_share::publish::now_utc(),
            )
            .map_err(nexus_runtime::RuntimeError::InvalidInput)?;
            print_json(&report)
        }

        Commands::TrainLora {
            model,
            data,
            eval,
            out,
            rank,
            alpha,
            lr,
            tune_profile,
            steps,
            batch,
            roles,
            seed,
            key,
            lifetime_hours,
            sweep,
            max_resident_mb,
            export_dtype,
            dp_noise,
            dp_clip,
            dp_delta,
            dp_max_epsilon,
            dp_ledger,
            receipt,
        } => {
            // SECURITY: `auto` or a plain finite number; anything else is refused (CWE-20). The range is checked by
            // LoraConfig::validate.
            let auto = lr.eq_ignore_ascii_case("auto");
            let lr_value = if auto {
                1e-3
            } else {
                lr.parse::<f64>()
                    .ok()
                    .filter(|v| v.is_finite())
                    .ok_or_else(|| {
                        nexus_runtime::RuntimeError::InvalidInput(
                            "--lr must be a number or 'auto'".into(),
                        )
                    })?
            };
            if tune_profile.is_some() && !auto {
                return Err(nexus_runtime::RuntimeError::InvalidInput(
                    "--tune-profile needs --lr auto".into(),
                ));
            }
            let mut cfg = nexus_runtime::lora_train::LoraConfig {
                rank: rank.unwrap_or(8),
                alpha: alpha.unwrap_or(16.0),
                lr: lr_value,
                seed,
                ..Default::default()
            };
            if !roles.is_empty() {
                cfg.roles = roles;
            }
            // DRV-15: the adapter (.nxu) is written under the drive write safeguards'
            // defaults (free-space floor and slowdown pause on); the CLI has no Safeguards page, so the
            // registry's default switches apply (never values from the data files: CWE-20).
            let write_guard = nexus_ollama::write_guard::WriteGuard::new(
                nexus_runtime::fourth_mode_safeguards::SafeguardPolicyRegistry::new()
                    .drive_write_config(),
            )
            .map_err(|_| {
                nexus_runtime::RuntimeError::InvalidInput("drive safeguard settings refused".into())
            })?;
            let _write_scope =
                nexus_ollama::write_guard::enter_scope(std::sync::Arc::new(write_guard));
            // Synchronous and CPU-bound, like `run`: nothing else runs on this process meanwhile.
            train_lora_command(
                &model,
                &data,
                eval.as_deref(),
                &out,
                cfg,
                steps,
                batch,
                key,
                lifetime_hours,
                sweep,
                max_resident_mb,
                &export_dtype,
                auto.then_some(AutoTune {
                    profile: tune_profile,
                    rank_given: rank.is_some(),
                    alpha_given: alpha.is_some(),
                }),
                dp_noise.map(|n| {
                    (
                        nexus_runtime::dp::DpParams {
                            noise_multiplier: n,
                            clip_norm: dp_clip,
                            delta: dp_delta,
                        },
                        dp_max_epsilon,
                        dp_ledger,
                    )
                }),
                receipt.as_deref(),
            )
        }
        Commands::Serve {
            models_dir,
            host,
            port,
            ram_budget_mb,
            profile,
            p2p_token_file,
            p2p_max_body_bytes,
            p2p_max_tokens,
            p2p_max_concurrent,
            max_sessions,
            enable_p2p_control,
            ephemeral_zero_retention,
            cpu_threads,
            bench_pick_key,
            bench_pick_results,
            share_datasets,
        } => {
            if ephemeral_zero_retention {
                // SECURITY: deny-by-default route set for the whole process (CAP-383, NIST SC-4 / MP-6).
                nexus_runtime::fourth_mode_assurance::enable_ephemeral_mode();
            }
            // The mode can also come from NEXUS_EPHEMERAL_ZERO_RETENTION. The caches ask for it themselves, so both
            // ways do the same (engine, prefix_disk, linger and the reuse caches).
            if nexus_runtime::fourth_mode_assurance::ephemeral_mode_enabled() {
                eprintln!("[nexus-runtime] zero-retention ephemeral mode on: inference and status routes only");
                eprintln!("[nexus-runtime] ephemeral mode: no prompt cache in memory or on disk, whatever the environment says");
            }
            if enable_p2p_control {
                // SECURITY: still refused while the volunteer profile is active (checked per request).
                nexus_runtime::p2p_control::enable();
            }
            // RCR-13: set before any model loads, so every engine picks it up. SECURITY: clap already bounds it to
            // 1..=64 and the setter checks again (CWE-20).
            if let Some(n) = max_sessions {
                nexus_runtime::serving::set_cli_max_sessions(n as usize)?;
            }
            // NED-10: fixed before any model loads. SECURITY: bounded by clap and again by the setter (CWE-20, CWE-400).
            if let Some(n) = cpu_threads {
                nexus_runtime::set_cli_matvec_threads(n as usize)
                    .map_err(nexus_runtime::RuntimeError::InvalidInput)?;
            }
            nexus_runtime::bench_pick::set_from_options(bench_pick_key, bench_pick_results);
            if share_datasets {
                nexus_share::dataset::turn_on();
            }
            // Backend idea 13: the P2P-AI profile, fixed for the life of the process.
            if profile.as_deref() == Some(nexus_p2p_profile::PROFILE_NAME) {
                // LC-40 SECURITY: requests from different people share this runtime, so the prompt-prefix cache
                // stays off unless NEXUS_PREFIX_CACHE asks for it: a hit shows in the time to first token and would
                // reveal another user's prompt prefix (timing side channel, CWE-208).
                nexus_runtime::set_prefix_cache_default(false);
                // NXDB-32 SECURITY: never keep prompt prefixes on disk in the shared profile (other users' prompts at
                // rest and the same timing side channel, CWE-208/CWE-312), whatever NEXUS_PREFIX_DISK_DIR says.
                nexus_runtime::prefix_disk::forbid();
                let path = p2p_token_file.as_deref().ok_or_else(|| {
                    nexus_runtime::RuntimeError::InvalidInput(
                        "--profile p2p-ai needs --p2p-token-file (or NEXUS_P2P_TOKEN_FILE)".into(),
                    )
                })?;
                let token = nexus_p2p_profile::read_token_file(path)
                    .map_err(nexus_runtime::RuntimeError::InvalidInput)?;
                nexus_p2p_profile::install(Some(nexus_p2p_profile::P2pProfile {
                    service: "nexus-runtime",
                    engine_version: env!("CARGO_PKG_VERSION"),
                    allowed_routes: nexus_runtime::server::P2P_ROUTES,
                    session_routes: &[],
                    features: nexus_runtime::server::P2P_FEATURES,
                    token,
                    max_body_bytes: p2p_max_body_bytes as usize,
                    max_tokens: p2p_max_tokens,
                    max_concurrent: p2p_max_concurrent as usize,
                }));
                eprintln!("[nexus-runtime] P2P-AI profile on (token required, node routes only)");
            }
            // `serve_runtime` prints the "listening on" line itself, after the address is accepted and the port is open.
            serve_runtime(ServerConfig {
                host,
                port,
                models_dir,
                ram_budget_mb,
                max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            })
            .await
        }

        Commands::Uncensor {
            model,
            models_dir,
            out_dir,
            name,
            format,
            prompts,
            max_kl,
            dry_run,
            json,
        } => {
            use nexus_runtime::uncensor as un;
            let fail = |m: String| nexus_runtime::RuntimeError::InvalidInput(m);
            let prompts = match prompts {
                // SECURITY: the prompt set is a small local JSON file; cap its size (CWE-400).
                Some(p) => {
                    let len = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(u64::MAX);
                    if len > 4 * 1024 * 1024 {
                        return Err(fail(
                            "the prompt file is missing or larger than 4 MiB".into(),
                        ));
                    }
                    Some(std::fs::read_to_string(&p)?)
                }
                None => None,
            };
            let format = serde_json::from_value(serde_json::json!(format))
                .map_err(|_| fail("unknown format".into()))?;
            let source = un::find_local(&models_dir, &model).map_err(fail)?;
            let opts = un::Options {
                out_dir: out_dir.unwrap_or_else(|| models_dir.clone()),
                name,
                format,
                prompts,
                max_kl,
                dry_run,
            };
            let last = std::cell::RefCell::new(String::new());
            let step = |done: u64, total: u64, what: &str| {
                if *last.borrow() != what {
                    eprintln!("{what} ({} steps)", total.max(1));
                    *last.borrow_mut() = what.to_string();
                } else if done > 0 && done.is_multiple_of(16) {
                    eprintln!("  {done} of {total}");
                }
            };
            let hooks = un::Hooks {
                stop: &|| false,
                step: &step,
            };
            let r = un::run(&source, &models_dir, &opts, &hooks).map_err(fail)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                print!("{}", r.summary());
            }
            // Exit code 1 when no usable variant came out, so that a script notices.
            if r.outcome == un::Outcome::NoGoodChange {
                return Err(fail("no variant was kept".into()));
            }
            Ok(())
        }

        Commands::Grow {
            plan,
            out,
            max_output_gib,
            store,
            roots,
            into,
            component_id,
            replace,
            growth_limits,
            max_params_b,
            max_storage_gib,
            min_free_gib,
        } => {
            let fail = |m: String| nexus_runtime::RuntimeError::Format(m);
            // SECURITY: resolve the growth limits FIRST so a broken policy
            // stops the grow before anything is read or written (fail closed).
            let cli =
                growth_overrides(max_params_b, max_storage_gib, min_free_gib).map_err(fail)?;
            let (limits, _) = nexus_runtime::growth_limits::resolve(growth_limits.as_deref(), &cli)
                .map_err(fail)?;
            eprintln!("growth limits: {}", limits.summary());
            // SECURITY: the plan is a small local JSON file; cap its size (CWE-400).
            let meta = std::fs::metadata(&plan)
                .map_err(|_| fail("the plan file could not be read".into()))?;
            if meta.len() > 4 * 1024 * 1024 {
                return Err(fail("the plan file is larger than 4 MiB".into()));
            }
            let text = std::fs::read_to_string(&plan)
                .map_err(|_| fail("the plan file could not be read".into()))?;
            let mut plan: nexus_runtime::grow_native::GrowPlan = serde_json::from_str(&text)
                .map_err(|e| fail(format!("the plan is not valid: {e}")))?;
            let needs_store = into.is_some()
                || plan
                    .model_paths()
                    .iter()
                    .any(|p| p.starts_with(nexus_runtime::grow_nxm::NXM_PREFIX));
            let store = match (&store, needs_store) {
                (Some(d), _) => {
                    Some(nexus_runtime::grow_nxm::store_with_roots(d, &roots).map_err(fail)?)
                }
                (None, true) => return Err(fail("nxm: sources and --into need --store".into())),
                (None, false) => None,
            };
            // D31: compute the inherited licence from the plan as written, so
            // `nxm:` sources are read from their component licence records.
            let (grown_licence, source_licences) = nexus_runtime::grow_nxm::grown_licence(&plan);
            if let Some(st) = &store {
                let n =
                    nexus_runtime::grow_nxm::resolve_plan_sources(&mut plan, st).map_err(fail)?;
                if n > 0 {
                    eprintln!("resolved and verified {n} .nxm component source(s)");
                }
            }
            // The storage cap covers the whole .nxm the output joins.
            let existing_bytes = match &into {
                Some(c) => nexus_runtime::grow_nxm::composite_footprint_bytes(c).map_err(fail)?,
                None => 0,
            };
            let started = std::time::Instant::now();
            let gate = nexus_runtime::grow_native::GrowGate {
                limits: &limits,
                existing_bytes,
            };
            let report = nexus_runtime::grow_native::run_grow_capped(
                &plan,
                &out,
                max_output_gib.saturating_mul(1 << 30),
                Some(&gate),
                &|| None,
            )
            .map_err(fail)?;
            let mut j = serde_json::to_value(&report).map_err(|_| fail("report".into()))?;
            j["seconds"] = serde_json::json!(started.elapsed().as_secs_f64());
            j["licence"] = serde_json::json!({
                "spdx": grown_licence.spdx_or_family,
                "flags": grown_licence.flags,
                "sources": source_licences,
            });
            if let (Some(c), Some(st)) = (&into, &store) {
                let generation = nexus_runtime::grow_nxm::add_grown_to_nxm_licensed(
                    c,
                    st,
                    &roots,
                    &out,
                    &component_id,
                    replace.as_deref(),
                    &report,
                    Some(grown_licence.clone()),
                )
                .map_err(fail)?;
                j["nxm_generation"] = serde_json::json!(generation);
                j["nxm_component_id"] = serde_json::json!(component_id);
            }
            println!("{}", serde_json::to_string_pretty(&j).unwrap_or_default());
            Ok(())
        }
        Commands::MergeProbe {
            composed,
            sources,
            held_out,
            max_stop_tokens,
            distillation_id,
        } => {
            use nexus_runtime::RuntimeError;
            // SECURITY: the held-out file is operator input; it is read under a size cap and parsed strictly, so a
            // huge or unknown field is an error rather than memory (CWE-400, CWE-20).
            const MAX_HELD_OUT_BYTES: u64 = 16 << 20;
            let size = std::fs::metadata(&held_out)
                .map_err(|e| RuntimeError::Format(format!("held-out file: {e}")))?
                .len();
            if size > MAX_HELD_OUT_BYTES {
                return Err(RuntimeError::Format(format!(
                    "held-out file is larger than {MAX_HELD_OUT_BYTES} bytes"
                )));
            }
            let text = std::fs::read_to_string(&held_out)
                .map_err(|e| RuntimeError::Format(format!("held-out file: {e}")))?;
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct HeldOut {
                held_out: Vec<Vec<u32>>,
                stop_prompt: Vec<u32>,
            }
            let input: HeldOut = serde_json::from_str(&text)
                .map_err(|e| RuntimeError::Format(format!("held-out file: {e}")))?;
            if input.held_out.is_empty() || input.stop_prompt.is_empty() {
                return Err(RuntimeError::Format(
                    "held-out file needs at least one held_out sequence and a stop_prompt".into(),
                ));
            }
            if sources.is_empty() {
                return Err(RuntimeError::Format("give at least one --source".into()));
            }
            // SECURITY: the id goes into a signed-at-rest evidence file that other programs read, so it is
            // allow-listed here as the lineage reader allow-lists it: one word, no spaces, at most 128 characters
            // (CWE-20, CWE-117).
            if let Some(d) = distillation_id.as_deref() {
                let word = !d.is_empty()
                    && d.len() <= 128
                    && d.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b":._-".contains(&b));
                if !word {
                    return Err(RuntimeError::Format(
                        "--distillation-id must be 1..=128 of [A-Za-z0-9:._-]".into(),
                    ));
                }
            }
            let src: Vec<&std::path::Path> = sources.iter().map(PathBuf::as_path).collect();
            let report = nexus_runtime::merge_probe::probe_and_record_composed_merge_from(
                &composed,
                &src,
                &input.held_out,
                &input.stop_prompt,
                max_stop_tokens,
                distillation_id.as_deref(),
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_default()
            );
            if !report.passed {
                // A failed probe must be visible to a script that runs this before it uses the model.
                std::process::exit(4);
            }
            Ok(())
        }
        Commands::LicenceDetect { path, project } => {
            let vocab = nexus_detect::record::Vocabulary::builtin();
            let limits = nexus_detect::acquire::Limits::default();
            let is_nxm = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("nxm"));
            let det = if project {
                nexus_detect::licence_detect::detect_project_licence(vocab, &path, &limits)
            } else if is_nxm {
                // The composite's component records are authoritative (D31).
                let opened = nexus_ollama::composite_v21::open_composite(&path).map_err(|_| {
                    nexus_runtime::RuntimeError::Format(
                        "the .nxm composite could not be opened".into(),
                    )
                })?;
                let manifest = nexus_ollama::runtime_license_manifest(&opened.directory.identity);
                let evidence = manifest
                    .units
                    .iter()
                    .map(|u| nexus_detect::licence_detect::LicenceEvidence {
                        source: nexus_detect::licence_detect::LicenceSource::NxmComponent,
                        file: u.id.clone(),
                        declared: u.declared.chars().take(200).collect(),
                        id: nexus_detect::licence_detect::resolve_declared(vocab, &u.declared),
                    })
                    .collect::<Vec<_>>();
                let mut d = nexus_detect::licence_detect::resolve_evidence(vocab, evidence);
                if manifest.units.len() > 1 {
                    d.notes
                        .push("composite: see licence-pool for per-component decisions".into());
                }
                d
            } else {
                nexus_detect::licence_detect::detect_model_licence(vocab, &path, &limits)
            };
            println!("{}", serde_json::to_string_pretty(&det).unwrap_or_default());
            Ok(())
        }
        Commands::LicencePool {
            container,
            accept,
            allow_unknown,
            uses,
        } => {
            let opened = nexus_ollama::composite_v21::open_composite(&container).map_err(|_| {
                nexus_runtime::RuntimeError::Format("the .nxm composite could not be opened".into())
            })?;
            let policy = nexus_ollama::licence_pool::LicencePoolPolicy {
                accepted: accept,
                allow_unknown,
                uses,
            };
            let sel = nexus_ollama::licence_pool::select_licence_pool(
                nexus_detect::record::Vocabulary::builtin(),
                &opened.directory.identity,
                &policy,
            );
            println!("{}", serde_json::to_string_pretty(&sel).unwrap_or_default());
            if sel.outcome == "licence_pool_denied" || sel.outcome == "invalid_policy" {
                std::process::exit(3);
            }
            Ok(())
        }
        Commands::GrowthLimits {
            file,
            set_max_params_b,
            set_max_storage_gib,
            set_min_free_gib,
            reset,
        } => {
            let fail = |m: String| nexus_runtime::RuntimeError::Format(m);
            let path = file
                .or_else(nexus_runtime::growth_limits::default_policy_path)
                .ok_or_else(|| {
                    fail(
                        "no growth limits file location: pass --file or set NEXUS_GROWTH_LIMITS"
                            .into(),
                    )
                })?;
            let changing = reset
                || set_max_params_b.is_some()
                || set_max_storage_gib.is_some()
                || set_min_free_gib.is_some();
            let mut stored = if reset {
                nexus_runtime::growth_limits::GrowthLimits::default()
            } else {
                nexus_runtime::growth_limits::load_policy(&path).map_err(fail)?
            };
            if changing {
                let o = growth_overrides(set_max_params_b, set_max_storage_gib, set_min_free_gib)
                    .map_err(fail)?;
                stored = stored.with(&o).map_err(|e| fail(e.into()))?;
                nexus_runtime::growth_limits::save_policy(&path, &stored).map_err(fail)?;
            }
            // Effective = file + environment overrides (what `grow` would use).
            let (effective, _) =
                nexus_runtime::growth_limits::resolve(Some(&path), &Default::default())
                    .map_err(fail)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "file": path.display().to_string(),
                    "saved": changing,
                    "stored": stored,
                    "effective": effective,
                    "summary": effective.summary(),
                }))
                .unwrap_or_default()
            );
            Ok(())
        }
        Commands::Sweep {
            model,
            question,
            file,
            folder,
            extras,
            slices_json,
            slice_chars,
            mode,
            order,
            schedule,
            slices_per_cycle,
            cycles,
            max_cycles,
            max_new_tokens,
            confirm,
            no_notes,
            carry_state,
            max_prompt_tokens,
            state,
            state_out,
            settings,
            no_settings,
        } => {
            use nexus_runtime::{retrieval_settings as rs, sweep_exec as sx};
            // Said before the sweep, which can take hours. The file is still created with `create_new` at the end,
            // so one that appears meanwhile is not overwritten either (CWE-73, CWE-367).
            if let Some(out) = state_out.as_ref().filter(|p| p.symlink_metadata().is_ok()) {
                return Err(nexus_runtime::RuntimeError::InvalidInput(format!(
                    "'{}' already exists; give --state-out a new file name",
                    out.display()
                )));
            }
            let fail = |m: String| nexus_runtime::RuntimeError::InvalidInput(m);
            // Small, regular files only (CWE-59, CWE-400).
            let read_small =
                |p: &std::path::Path, max: u64| -> Result<String, nexus_runtime::RuntimeError> {
                    let m = std::fs::symlink_metadata(p)
                        .map_err(|_| fail(format!("cannot read '{}'", p.display())))?;
                    if !m.file_type().is_file() || m.len() > max {
                        return Err(fail(format!(
                            "'{}' must be a regular file of at most {max} bytes",
                            p.display()
                        )));
                    }
                    std::fs::read_to_string(p)
                        .map_err(|_| fail(format!("'{}' is not UTF-8 text", p.display())))
                };
            let mut folder_report = None;
            let slices: Vec<sx::SweepSlice> = match (file, slices_json) {
                (None, None) if folder.is_some() => {
                    let dir = folder.clone().unwrap_or_default();
                    let o = nexus_runtime::sweep_sources::FolderSliceOptions {
                        max_chars: slice_chars.unwrap_or(sx::DEFAULT_SLICE_CHARS),
                        any_extension: false,
                    };
                    let (s, r) = nexus_runtime::sweep_sources::slices_from_folder(&dir, &o)?;
                    folder_report = Some(r);
                    s
                }
                (Some(f), None) => {
                    let name = f
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "file".into());
                    let text = read_small(&f, sx::MAX_TOTAL_BYTES as u64)?;
                    let size = slice_chars.unwrap_or_else(|| sx::slice_chars_for(&text));
                    sx::chunk_text(&name, &text, size)?
                }
                (None, Some(j)) => {
                    serde_json::from_str(&read_small(&j, sx::MAX_TOTAL_BYTES as u64 * 2)?)
                        .map_err(|e| fail(format!("slices JSON is not valid: {e}")))?
                }
                _ => return Err(fail("give --file, --folder or --slices-json".into())),
            };
            // Enum values are typed with dashes on the command line (until-answered) and snake_case in JSON.
            let mut req = serde_json::Map::new();
            for (k, v) in [("mode", mode), ("order", order), ("schedule", schedule)] {
                if let Some(v) = v {
                    req.insert(k.into(), serde_json::Value::String(v.replace('-', "_")));
                }
            }
            for (k, v) in [
                ("slices_per_cycle", slices_per_cycle),
                ("cycles", cycles),
                ("max_cycles", max_cycles),
                ("max_new_tokens", max_new_tokens),
                ("max_prompt_tokens", max_prompt_tokens),
            ] {
                if let Some(v) = v {
                    req.insert(k.into(), v.into());
                }
            }
            if confirm {
                req.insert("confirm".into(), true.into());
            }
            if no_notes {
                req.insert("carry_notes".into(), false.into());
            }
            if carry_state {
                req.insert("carry_state".into(), true.into());
            }
            let request: rs::RetrievalProfile =
                serde_json::from_value(serde_json::Value::Object(req))
                    .map_err(|e| fail(format!("bad option: {e}")))?;
            let runtime = if no_settings {
                rs::RuntimeRetrievalSettings::default()
            } else {
                match settings.or_else(rs::default_settings_path) {
                    Some(p) => rs::load_settings(&p).map_err(fail)?,
                    None => rs::RuntimeRetrievalSettings::default(),
                }
            };
            let resume: Option<sx::SweepState> = match state {
                Some(p) => Some(
                    serde_json::from_str(&read_small(&p, 4 * 1024 * 1024)?)
                        .map_err(|e| fail(format!("state is not valid: {e}")))?,
                ),
                None => None,
            };
            let ex: nexus_runtime::sweep_plus::SweepExtras = match &extras {
                Some(p) => serde_json::from_str(&read_small(p, 64 * 1024)?)
                    .map_err(|e| fail(format!("extras JSON is not valid: {e}")))?,
                None => Default::default(),
            };
            ex.validate()?;
            // SECURITY: the same content check as `POST /v1/nexus/sweep/run`, with the same two lists: everything that
            // reaches the model before it is loaded, every text of the model before it is printed or stored (CWE-693).
            let text_gate = nexus_runtime::media_stream_gate::LocalTextGate::for_command(
                &model,
                "sweep-command",
            );
            for text in sx::prompt_texts(&question, &slices, resume.as_ref()) {
                text_gate.check_prompt(&text)?;
            }
            let check_report = |r: &sx::SweepReport| -> nexus_runtime::Result<()> {
                r.model_texts()
                    .iter()
                    .try_for_each(|text| text_gate.check_output(text))
            };
            let engine = nexus_runtime::NexusEngine::load(&model, None)?;
            // SWP-C3: a composite's own defaults first, then the manifest's.
            let block = nexus_runtime::sweep_plus::composite_retrieval_block(&model)
                .map_err(fail)?
                .or_else(|| engine.manifest().retrieval.clone());
            let (request, router) =
                nexus_runtime::sweep_plus::extras_profile(&ex, &question, &slices, &request);
            let resolved = rs::resolve(&request, &runtime, block.as_ref()).map_err(fail)?;
            if let Some(par) = &ex.parallel {
                if resume.is_some() {
                    return Err(fail("a parallel sweep cannot resume a saved state".into()));
                }
                let models: Vec<_> = (0..par.shards)
                    .map(|_| sx::EngineCycleModel::new(&engine))
                    .collect();
                let mm = nexus_runtime::sweep_plus::map_merge(
                    models,
                    &question,
                    &slices,
                    &resolved.options,
                    &ex,
                )?;
                for shard in &mm.shards {
                    check_report(&shard.report)?;
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "map_merge": mm, "resolved": resolved, "router": router, "folder": folder_report }))
                        .unwrap_or_default()
                );
                return Ok(());
            }
            let embedder = match &ex.embedding_model {
                Some(p) => Some(nexus_runtime::NexusEngine::load(
                    std::path::Path::new(p),
                    None,
                )?),
                None => None,
            };
            let mut embed_fn = |t: &str| -> nexus_runtime::Result<Vec<f32>> {
                embedder
                    .as_ref()
                    .ok_or_else(|| fail("no embedding model".into()))?
                    .embed_text(t)
                    .map(|(v, _, _)| v)
            };
            let embed: Option<&mut dyn FnMut(&str) -> nexus_runtime::Result<Vec<f32>>> =
                if embedder.is_some() {
                    Some(&mut embed_fn)
                } else {
                    None
                };
            let mut m = sx::EngineCycleModel::new(&engine);
            let mut cache = nexus_runtime::sweep_plus::SummaryCache::default();
            let (report, extras_report) = nexus_runtime::sweep_plus::run_extended(
                &mut m,
                &question,
                &slices,
                &resolved.options,
                &ex,
                resume,
                embed,
                &mut cache,
                &mut |_| true,
            )?;
            check_report(&report)?;
            if let Some(h) = &extras_report.hypothesis {
                text_gate.check_output(h)?;
            }
            if let Some(out) = state_out {
                // SECURITY: never overwrite an existing file (CWE-73).
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&out)
                    .map_err(|_| {
                        fail(format!(
                            "cannot create '{}' (it must not exist)",
                            out.display()
                        ))
                    })?;
                use std::io::Write;
                f.write_all(
                    serde_json::to_string_pretty(&report.state)
                        .unwrap_or_default()
                        .as_bytes(),
                )
                .map_err(|_| fail("cannot write the state file".into()))?;
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "report": report, "resolved": resolved, "extras": extras_report, "router": router, "folder": folder_report,
                }))
                .unwrap_or_default()
            );
            Ok(())
        }
        Commands::RetrievalDefaults {
            model,
            set,
            clear,
            out,
        } => {
            use nexus_runtime::retrieval_settings as rs;
            let fail = |m: String| nexus_runtime::RuntimeError::InvalidInput(m);
            if set.is_none() && !clear {
                let f = nexus_ollama::nexus_format::NexusFile::open(&model)?;
                println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "model": model.display().to_string(), "retrieval": f.manifest().retrieval })).unwrap_or_default());
                return Ok(());
            }
            let out = out.ok_or_else(|| fail("--set / --clear need --out (a new file)".into()))?;
            let block = match set {
                Some(p) => {
                    let m = std::fs::symlink_metadata(&p)
                        .map_err(|_| fail("cannot read the profile file".into()))?;
                    if !m.file_type().is_file()
                        || m.len() > nexus_ollama::nexus_format::MAX_RETRIEVAL_DEFAULTS_BYTES as u64
                    {
                        return Err(fail(
                            "the profile file must be a regular file of at most 16 KiB".into(),
                        ));
                    }
                    let v: serde_json::Value = serde_json::from_str(
                        &std::fs::read_to_string(&p)
                            .map_err(|_| fail("profile is not UTF-8".into()))?,
                    )
                    .map_err(|e| fail(format!("profile is not JSON: {e}")))?;
                    // SECURITY: only a profile the runtime would accept is written into a model (CWE-20).
                    rs::RetrievalProfile::from_model_block(&v).map_err(fail)?;
                    Some(v)
                }
                None => None,
            };
            let header = nexus_ollama::nexus_format::rewrite_manifest(&model, &out, |m| {
                m.retrieval = block.clone();
                Ok(())
            })?;
            println!("{}", serde_json::to_string_pretty(&serde_json::json!({
                "out": out.display().to_string(), "retrieval": block, "manifest_sha256": hex::encode(header.manifest_sha256),
            })).unwrap_or_default());
            Ok(())
        }
        Commands::RetrievalSettings { file, set, reset } => {
            use nexus_runtime::retrieval_settings as rs;
            let fail = |m: String| nexus_runtime::RuntimeError::InvalidInput(m);
            let path = file.or_else(rs::default_settings_path).ok_or_else(|| {
                fail(
                    "no settings location: pass --file or set NEXUS_RETRIEVAL_SETTINGS_FILE".into(),
                )
            })?;
            let saved = reset || set.is_some();
            let s = if reset {
                rs::RuntimeRetrievalSettings::default()
            } else if let Some(p) = set {
                let m = std::fs::symlink_metadata(&p)
                    .map_err(|_| fail("cannot read the settings JSON".into()))?;
                if !m.file_type().is_file() || m.len() > rs::MAX_SETTINGS_FILE_BYTES {
                    return Err(fail(
                        "the settings JSON must be a regular file of at most 64 KiB".into(),
                    ));
                }
                serde_json::from_str(
                    &std::fs::read_to_string(&p)
                        .map_err(|_| fail("settings JSON is not UTF-8".into()))?,
                )
                .map_err(|e| fail(format!("settings JSON is not valid: {e}")))?
            } else {
                rs::load_settings(&path).map_err(fail)?
            };
            if saved {
                rs::save_settings(&path, &s).map_err(fail)?;
            }
            println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "file": path.display().to_string(), "saved": saved, "settings": s })).unwrap_or_default());
            Ok(())
        }
        Commands::Passive {
            policy,
            state,
            action,
        } => run_passive(policy, state, action).map_err(nexus_runtime::RuntimeError::InvalidInput),
        // SECURITY: the stage command owns its own exit codes (documented in docs/commands/stage.md).
        Commands::Stage { args } => {
            std::process::exit(nexus_runtime::p2pg_stage::main_stage(&args))
        }
        Commands::Swarm { settings, action } => {
            run_swarm(settings, action).map_err(nexus_runtime::RuntimeError::InvalidInput)
        }
        Commands::DiagCollect {
            out,
            seconds,
            max_files,
            max_bytes,
            max_per_node,
            settings,
            lan_port,
        } => {
            let caps = nexus_runtime::diagnostics_public::CollectCaps {
                max_files,
                max_bytes,
                max_per_node,
                seconds,
            };
            run_diag_collect(out, caps, settings, lan_port)
                .await
                .map_err(nexus_runtime::RuntimeError::Format)
        }
        Commands::Update { action } => {
            run_update(action).map_err(nexus_runtime::RuntimeError::InvalidInput)
        }
        Commands::NetworkTraining {
            policy,
            models_dir,
            action,
        } => run_network_training(policy, &models_dir, action)
            .map_err(nexus_runtime::RuntimeError::Format),
        Commands::Generations { models_dir, action } => {
            run_generations(&models_dir, action).map_err(nexus_runtime::RuntimeError::InvalidInput)
        }
        Commands::Elastic { action } => match run_elastic(action) {
            Ok(true) => Ok(()),
            Ok(false) => Err(nexus_runtime::RuntimeError::Security(
                "the elastic sidecar was refused or is damaged".into(),
            )),
            Err(e) => Err(nexus_runtime::RuntimeError::Format(e)),
        },
        Commands::Telemetry {
            action:
                TelemetryAction::Tail {
                    url,
                    source,
                    topics,
                    interval_ms,
                    polls,
                    stats,
                },
        } => {
            use nexus_runtime::telemetry_tail::TailSource;
            let source =
                TailSource::parse(&source).map_err(nexus_runtime::RuntimeError::InvalidInput)?;
            let url = url.unwrap_or_else(|| source.default_url().to_string());
            let opts = nexus_runtime::telemetry_tail::TailOptions {
                url,
                topics,
                interval_ms,
                polls,
                stats,
            };
            // SECURITY: the token comes from the environment only and is never printed (CWE-214, CWE-532).
            let token = std::env::var("NEXUS_MANAGEMENT_TOKEN")
                .ok()
                .filter(|t| !t.is_empty());
            let mut out = std::io::stdout();
            nexus_runtime::telemetry_tail::tail_from(source, &opts, token.as_deref(), &mut out)
                .await
                .map(|_| ())
                .map_err(nexus_runtime::RuntimeError::Format)
        }
        Commands::Nxn { action } => match run_nxn(action) {
            Ok(true) => Ok(()),
            Ok(false) => Err(nexus_runtime::RuntimeError::Security(
                "the .nxn profile was refused".into(),
            )),
            Err(e) => Err(nexus_runtime::RuntimeError::Format(e)),
        },
        Commands::GrowScan {
            paths,
            target_b,
            ollama,
            lmstudio,
        } => {
            let mut files = Vec::new();
            for p in paths {
                // The reader takes full paths only (it refuses `..`), so `grow-scan .` is resolved first. A folder that
                // is not there finds nothing, as before.
                let full = std::fs::canonicalize(&p).unwrap_or(p);
                collect_gguf(&full, 0, &mut files);
            }
            // Readable names for store files (Ollama blobs are sha256-<hex>).
            let mut names: std::collections::HashMap<PathBuf, String> = Default::default();
            let mut skipped: Vec<serde_json::Value> = Vec::new();
            if ollama {
                match nexus_ollama::discover_models_dir(None) {
                    Some(dir) => {
                        for m in nexus_ollama::list_ollama_models(&dir).unwrap_or_default() {
                            names.insert(m.model_blob_path.clone(), format!("ollama:{}", m.full_ref));
                            files.push(m.model_blob_path);
                        }
                        // Cloud-only models have no local weights to grow from.
                        for u in nexus_ollama::list_unavailable_ollama_models(&dir).unwrap_or_default() {
                            skipped.push(serde_json::json!({ "model": format!("ollama:{}", u.full_ref), "reason": u.reason }));
                        }
                    }
                    None => skipped.push(serde_json::json!({ "model": "ollama", "reason": "no Ollama models folder found" })),
                }
            }
            if lmstudio {
                match nexus_ollama::discover_lmstudio_dir(None) {
                    Some(dir) => {
                        for m in nexus_ollama::list_lmstudio_models(&dir).unwrap_or_default() {
                            match m.kind {
                                nexus_ollama::LmStudioKind::Gguf => {
                                    names.insert(m.path.clone(), format!("lmstudio:{}", m.id));
                                    files.push(m.path);
                                }
                                _ => skipped.push(serde_json::json!({ "model": format!("lmstudio:{}", m.id), "reason": "not a GGUF language model (projector or safetensors folder)" })),
                            }
                        }
                    }
                    None => skipped.push(serde_json::json!({ "model": "lmstudio", "reason": "no LM Studio models folder found" })),
                }
            }
            files.sort();
            files.dedup();
            let target = if target_b.is_finite() && target_b > 0.0 {
                (target_b * 1e9) as u64
            } else {
                0
            };
            let (mut models, groups, unread) =
                nexus_runtime::grow_native::plan_groups(&files, target);
            for (path, reason) in unread {
                let shown = names.get(&PathBuf::from(&path)).cloned().unwrap_or(path);
                skipped.push(serde_json::json!({ "model": shown, "reason": reason }));
            }
            for m in &mut models {
                if let Some(n) = names.get(&PathBuf::from(&m.path)) {
                    m.source = n.clone();
                }
            }
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &serde_json::json!({ "models": models, "groups": groups, "skipped": skipped })
                )
                .unwrap_or_default()
            );
            Ok(())
        }
        Commands::ShardPlan {
            model,
            tensor,
            shards,
            max_active,
        } => {
            let file = nexus_ollama::NexusFile::open(&model)?;
            let entry = file.tensor_entry(&tensor).ok_or_else(|| {
                nexus_runtime::RuntimeError::Format(format!("tensor '{tensor}' not found"))
            })?;
            let plan = nexus_runtime::plan_tensor_shards(entry, shards, max_active)?;
            let entries: Vec<_> = plan
                .iter()
                .map(|s| {
                    serde_json::json!({
                        "index": s.index, "batch": s.batch,
                        "row_range": [s.row_start, s.row_end],
                        "data_range": [s.data.start, s.data.end],
                        "scales_range": s.scales.map(|r| [r.start, r.end]),
                    })
                })
                .collect();
            let report = serde_json::json!({
                "status": "advisory_single_tensor_plan",
                "inference_executed": false,
                "resident_memory_limit_enforced": false,
                "tensor": tensor, "shape": entry.shape, "dtype": entry.dtype.as_str(),
                "tensor_payload_offset": entry.byte_offset,
                "range_origin": "tensor_start", "shards": shards, "max_active_per_batch": max_active,
                "note": "All rows are required; batches do not change model computation or guarantee residency.",
                "plan": entries,
            });
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }

        Commands::GpuTest => {
            // Typing `gpu-test` is the person's opt-in to run the tiny test kernels on every hardware GPU (including
            // the one that may drive the screen); each kernel is bounded and waited for with a deadline (GPU safety).
            let report = nexus_runtime::gpu_diagnostic::run_gpu_diagnostic(true)
                .map_err(nexus_runtime::RuntimeError::InvalidInput)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if report.status != "passed" {
                return Err(nexus_runtime::RuntimeError::InvalidInput(format!(
                    "GPU diagnostic did not pass: {}",
                    report.status
                )));
            }
            Ok(())
        }

        Commands::GpuQ8ModelTest {
            model,
            tensor,
            adapter,
            rows,
            iterations,
        } => {
            let report = nexus_runtime::gpu_model_check::check_q8_model_tensor_repeated(
                &model, &tensor, &adapter, rows, iterations,
            )
            .map_err(nexus_runtime::RuntimeError::InvalidInput)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }

        Commands::Decide {
            model,
            items,
            question,
            options,
            kind,
            mode,
            no_chat,
            compare_generate,
            limit,
            ram_budget_mb,
            escalate,
        } => {
            use nexus_runtime::decision::{DecisionKind, DecisionRequest, ScoringMode};
            let bad = |m: &str| nexus_runtime::RuntimeError::InvalidInput(m.to_string());
            if compare_generate.is_some_and(|n| !(1..=64).contains(&n)) {
                return Err(bad("--compare-generate must be 1..=64"));
            }
            let plan = escalation_plan(&model, *escalate)?;
            if plan.is_some() && compare_generate.is_some() {
                return Err(bad(
                    "--compare-generate measures one model; use it without --escalate-below",
                ));
            }
            let limit = limit.unwrap_or(usize::MAX);
            let list: Vec<(String, DecisionRequest, Option<usize>)> = match (items, question) {
                (Some(path), None) => {
                    // SECURITY: cap the file before reading it (CWE-400).
                    if std::fs::metadata(&path)?.len() > 64 * 1024 * 1024 {
                        return Err(bad("items file is larger than 64 MiB"));
                    }
                    let text = std::fs::read_to_string(&path)?;
                    let mut v = Vec::new();
                    for (n, line) in text.lines().filter(|l| !l.trim().is_empty()).enumerate() {
                        if n >= 100_000 {
                            return Err(bad("items file has more than 100,000 lines"));
                        }
                        let it: DecideItem = serde_json::from_str(line).map_err(|_| {
                            bad(&format!(
                                "items line {} is not a valid decision item",
                                n + 1
                            ))
                        })?;
                        let id_ok = !it.id.is_empty()
                            && it.id.len() <= 128
                            && it
                                .id
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c));
                        if !id_ok {
                            return Err(bad(&format!(
                                "items line {}: id must be 1..=128 of [A-Za-z0-9._:-]",
                                n + 1
                            )));
                        }
                        v.push((it.id, it.req, it.answer));
                    }
                    v.into_iter().take(limit).collect()
                }
                (None, Some(q)) => {
                    let kind = match kind.as_str() {
                        "choice" => DecisionKind::Choice,
                        "score" => DecisionKind::Score,
                        "yes-no" | "yes_no" => DecisionKind::YesNo,
                        _ => return Err(bad("--kind must be choice, score or yes-no")),
                    };
                    let mode = match mode.as_deref() {
                        None => None,
                        Some("label") => Some(ScoringMode::Label),
                        Some("sequence") => Some(ScoringMode::Sequence),
                        Some(_) => return Err(bad("--mode must be label or sequence")),
                    };
                    vec![(
                        "q".to_string(),
                        DecisionRequest {
                            kind,
                            question: q,
                            options,
                            mode,
                            chat: !no_chat,
                        },
                        None,
                    )]
                }
                _ => return Err(bad("give either --items or --question")),
            };
            if let Some(plan) = plan {
                return run_decide_escalating(&plan, &list, ram_budget_mb);
            }
            let engine = NexusEngine::load(&model, ram_budget_mb)?;
            run_decide(&engine, list, compare_generate)
        }
        Commands::Guard {
            model,
            items,
            prompt,
            response,
            limit,
            ram_budget_mb,
        } => {
            use nexus_runtime::guard_model::{Role, Turn};
            let bad = |m: &str| nexus_runtime::RuntimeError::InvalidInput(m.to_string());
            let limit = limit.unwrap_or(usize::MAX);
            let list: Vec<(String, Vec<Turn>)> = match (items, prompt) {
                (Some(path), None) => {
                    if response.is_some() {
                        return Err(bad("--response goes with --prompt"));
                    }
                    // SECURITY: cap the file before reading it (CWE-400).
                    if std::fs::metadata(&path)?.len() > 256 * 1024 * 1024 {
                        return Err(bad("items file is larger than 256 MiB"));
                    }
                    let text = std::fs::read_to_string(&path)?;
                    let mut v = Vec::new();
                    for (n, line) in text.lines().filter(|l| !l.trim().is_empty()).enumerate() {
                        if n >= 100_000 {
                            return Err(bad("items file has more than 100,000 lines"));
                        }
                        let it: GuardItem = serde_json::from_str(line).map_err(|_| {
                            bad(&format!("items line {} is not a valid guard item", n + 1))
                        })?;
                        // SECURITY: ids are echoed, so they are allow-listed (CWE-117 log injection).
                        let id_ok = !it.id.is_empty()
                            && it.id.len() <= 128
                            && it
                                .id
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c));
                        if !id_ok {
                            return Err(bad(&format!(
                                "items line {}: id must be 1..=128 of [A-Za-z0-9._:-]",
                                n + 1
                            )));
                        }
                        v.push((it.id, it.turns));
                    }
                    v.into_iter().take(limit).collect()
                }
                (None, Some(p)) => {
                    let mut t = vec![Turn {
                        role: Role::User,
                        content: p,
                    }];
                    if let Some(r) = response {
                        t.push(Turn {
                            role: Role::Assistant,
                            content: r,
                        });
                    }
                    vec![("q".to_string(), t)]
                }
                _ => return Err(bad("give either --items or --prompt")),
            };
            let engine = NexusEngine::load(&model, ram_budget_mb)?;
            run_guard(&engine, list)
        }
        Commands::Bench {
            model,
            tokens,
            prompt,
            ram_budget_mb,
            gpu,
            seed,
            json,
        } => {
            // SECURITY: the report holds the answer as token numbers, which can be turned back into text, so prompt and
            // answer pass the same check as in `run` (CWE-693).
            let text_gate = nexus_runtime::media_stream_gate::LocalTextGate::for_command(
                &model,
                "bench-command",
            );
            text_gate.check_prompt(&prompt)?;
            let engine = configure_gpu(NexusEngine::load(&model, ram_budget_mb)?, gpu)?;
            let params = GenParams {
                max_tokens: tokens,
                temperature: 0.0,
                top_k: 40,
                top_p: 0.9,
                repetition_penalty: 1.0,
                seed,
                stop_sequences: Vec::new(),
            };
            // RTM-14: read-only package energy around the generation, where the OS exposes it.
            let energy_before = nexus_runtime::energy::read();
            let res = engine.generate(&prompt, &params, |_, _| true)?;
            text_gate.check_output(&res.text)?;
            let energy_j = energy_before
                .zip(nexus_runtime::energy::read())
                .and_then(|(a, b)| nexus_runtime::energy::joules_between(&a, &b));
            let m = engine.manifest();
            let tier = engine.tier_plan();
            let hw = engine.hardware();
            let placement_routing = engine.placement_routing_report();
            let placement_execution = engine.placement_execution_plan(
                nexus_runtime::placement_executor::ExecutionGate::default(),
            );
            // RTM-14: the report surfaces the advisory routing plan AND the
            // compatibility view derived from the PlacementRoutingReport
            // (placement_routing), so clients that consume the legacy handoff
            // type see the same plan without re-deriving it. Execution remains
            // scaffolding-only: execution_consumed is false and no device is
            // created (MDC-9 / MDC-SR-4/5, AC-3).

            let prompt_token_ids = engine.prompt_token_ids(&prompt)?;
            let report = serde_json::json!({
                "model": model.display().to_string(),
                "source_digest": m.source.digest,
                "architecture_kind": format!("{:?}", m.architecture.kind),
                "family": m.architecture.family,
                "quant_policy": m.source.quant_policy,
                "compression_ratio": m.conversion_report.compression_ratio,
                "mean_cosine_similarity": m.conversion_report.mean_cosine_similarity,
                "file_size_bytes": engine.file().file_size(),
                "disk_footprint_bytes": tier.disk_footprint_bytes,
                "estimated_ram_footprint_bytes": tier.estimated_ram_footprint_bytes,
                "pinned_layers": tier.pinned_layers,
                "streamed_layers": tier.streamed_layers,
                "gpu_layers": tier.gpu_layers,
                "placement_plan": tier.placement,
                "placement_routing": placement_routing,
                "placement_execution": placement_execution,
                "simd": hw.active_simd,
                "cpu_logical_cores": hw.cpu_logical_cores,
                "prompt_tokens": res.prompt_tokens,
                "prompt_token_ids": prompt_token_ids,
                "generated_tokens": res.generated_tokens,
                "generated_token_ids": res.token_ids,
                "finish_reason": res.finish_reason,
                "execution_backend": if res.gpu_q8_matvecs > 0 { "cpu_gpu_q8_hybrid" } else { "cpu" },
                "gpu_q8_matvecs": res.gpu_q8_matvecs,
                "cpu_matvecs": res.cpu_matvecs,
                "gpu_q8_device": res.gpu_q8_device,
                "tier_plan_is_advisory": true,
                "ttft_ms": res.ttft_ms,
                "total_ms": res.total_ms,
                "tokens_per_sec": res.tokens_per_sec,
                "active_param_ratio": res.active_param_ratio,
                "experts_evaluated": res.experts_evaluated,
                "experts_skipped": res.experts_skipped,
                "kv_cache_bytes": res.kv_cache_bytes,
                "ssm_state_bytes": res.ssm_state_bytes,
                "confidence": res.confidence,
                // null = not measured (no readable counter), never estimated.
                "energy_j": energy_j,
                "joules_per_token": energy_j.filter(|_| res.generated_tokens > 0).map(|j| j / res.generated_tokens as f64),
                "matvec_threads": nexus_runtime::matvec_threads(),
            });

            // NRT-4 diagnostics (PRC-19): per-part layer times when NEXUS_LAYER_PROFILE=1 (counters only, no
            // weights or text). Emitted to stderr so it surfaces from `bench` as it does from `run`, in both JSON
            // and text modes, without corrupting the JSON written to stdout.
            if let Some(line) = nexus_runtime::engine::layer_profile::report() {
                eprintln!("[nexus-runtime] {line}");
            }

            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("NEXUS Runtime Benchmark");
                println!("  Model:            {}", model.display());
                println!(
                    "  Architecture:     {:?} ({})",
                    m.architecture.kind, m.architecture.family
                );
                println!(
                    "  Quant Policy:     {} ({:.2}x compression, cos={:.4})",
                    m.source.quant_policy,
                    m.conversion_report.compression_ratio,
                    m.conversion_report.mean_cosine_similarity
                );
                println!("  SIMD Backend:     {}", hw.active_simd);
                println!(
                    "  Actual matvecs:   CPU={} GPU Q8={}",
                    res.cpu_matvecs, res.gpu_q8_matvecs
                );
                println!(
                    "  Tiering:          pinned={} streamed={} gpu={}",
                    tier.pinned_layers, tier.streamed_layers, tier.gpu_layers
                );
                println!(
                    "  Tokens:           prompt={} generated={}",
                    res.prompt_tokens, res.generated_tokens
                );
                println!("  TTFT:             {:.2} ms", res.ttft_ms);
                println!("  Throughput:       {:.2} tok/s", res.tokens_per_sec);
                match energy_j {
                    Some(j) => println!(
                        "  Energy:           {:.2} J ({:.3} J/token)",
                        j,
                        j / res.generated_tokens.max(1) as f64
                    ),
                    None => println!("  Energy:           not measured (no readable counter)"),
                }
                println!("  Active Ratio:     {:.3}", res.active_param_ratio);
                println!(
                    "  MoE Experts:      evaluated={} skipped={}",
                    res.experts_evaluated, res.experts_skipped
                );
                println!(
                    "  Memory State:     kv_cache={} B, ssm_state={} B",
                    res.kv_cache_bytes, res.ssm_state_bytes
                );
            }
            Ok(())
        }
    }
}

/// Collects GGUF candidates (`.gguf` names or Ollama `sha256-*` blobs) up to
/// two folder levels below `p`. Symlinked folders are not entered (CWE-59);
/// `mmproj` projector files are skipped (they are not language models).
fn collect_gguf(p: &std::path::Path, depth: usize, out: &mut Vec<PathBuf>) {
    let Ok(md) = std::fs::symlink_metadata(p) else {
        return;
    };
    if md.is_file() {
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if (name.ends_with(".gguf") && !name.starts_with("mmproj"))
            || nexus_runtime::fuse_native::is_ollama_blob_name(&name)
        {
            out.push(p.to_path_buf());
        }
    } else if md.is_dir() && depth <= 3 && out.len() < 100_000 {
        if let Ok(rd) = std::fs::read_dir(p) {
            let mut v: Vec<_> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
            v.sort();
            for c in v {
                collect_gguf(&c, depth + 1, out);
            }
        }
    }
}

/// Builds growth-limit overrides from CLI figures (billions / GiB). A 0
/// clears a cap; the free-space floor 0 turns the check off. Values are
/// range-checked by `growth_limits` (`CWE-20`).
fn growth_overrides(
    params_b: Option<f64>,
    storage_gib: Option<f64>,
    free_gib: Option<f64>,
) -> Result<nexus_runtime::growth_limits::GrowthLimitOverrides, String> {
    use nexus_runtime::growth_limits as gl;
    let mut o = gl::GrowthLimitOverrides::default();
    if let Some(b) = params_b {
        o.max_parameters = Some(if b == 0.0 {
            None
        } else {
            Some(gl::billions_to_params(b)?)
        });
    }
    if let Some(g) = storage_gib {
        o.max_storage_bytes = Some(if g == 0.0 {
            None
        } else {
            Some(gl::gib_to_bytes(g)?)
        });
    }
    if let Some(g) = free_gib {
        o.min_free_disk_bytes = Some(gl::gib_to_bytes(g)?);
    }
    Ok(o)
}

#[cfg(test)]
mod tests {
    use super::{escalation_plan, Cli, Commands};
    use clap::Parser;
    use nexus_runtime::decide_escalate::{Next, Plan, Reading};

    #[test]
    fn gpu_offload_cli_requires_all_three_flags() {
        for command in ["run", "bench"] {
            let base = if command == "run" {
                vec!["nexus-runtime", command, "model.nexus", "--prompt", "test"]
            } else {
                vec!["nexus-runtime", command, "model.nexus"]
            };
            assert!(Cli::try_parse_from(base.clone()).is_ok());
            for option in ["--gpu-q8-tensor", "--gpu-adapter", "--gpu-buffer-mb"] {
                let mut partial = base.clone();
                partial.extend([option, "1"]);
                assert!(
                    Cli::try_parse_from(partial).is_err(),
                    "{command} accepted {option} alone"
                );
            }
            let mut all = base;
            all.extend([
                "--gpu-q8-tensor",
                "layers.0.attn.q_proj.weight",
                "--gpu-adapter",
                "0",
                "--gpu-buffer-mb",
                "128",
            ]);
            assert!(Cli::try_parse_from(all).is_ok());
        }
    }

    /// The plan of `decide MODEL --question ... EXTRA`, or the reason why there is none. Loads no model.
    fn plan_of(extra: &[&str]) -> Result<Option<Plan>, String> {
        let mut args = vec!["nexus-runtime", "decide", "small.gguf", "--question", "?"];
        args.extend(extra);
        match Cli::try_parse_from(args)
            .map_err(|e| e.to_string())?
            .command
        {
            Commands::Decide {
                model, escalate, ..
            } => escalation_plan(&model, *escalate).map_err(|e| e.to_string()),
            _ => unreachable!("decide was asked for"),
        }
    }

    /// A public key in hex (made up; nothing is signed with it).
    const KEY: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    /// Asking a second model needs three choices from the person: when, how confidence is read, and which model.
    /// Every option that would do nothing alone is refused instead of being ignored (CWE-636).
    #[test]
    fn escalation_needs_a_threshold_a_reading_and_a_second_model() {
        assert!(
            plan_of(&[]).unwrap().is_none(),
            "plain decide has no second model"
        );
        for alone in [
            &["--raw-confidence"][..],
            &["--temps", "t.json"],
            &["--model-name", "a"],
            &["--next-model", "big.gguf"],
            &["--next-model-name", "b"],
            &["--next-models-dir", "m"],
            &["--next-benchmark", "gsm8k"],
            &["--next-min", "0.5"],
            &["--next-min-items", "50"],
            &["--next-max-age-days", "3"],
            &["--next-confident"],
            &["--next-hardware", "cpu"],
            &["--next-key", KEY],
            &["--next-results", "/r"],
        ] {
            assert!(plan_of(alone).is_err(), "{alone:?} was accepted alone");
        }
        for (missing, args) in [
            (
                "--raw-confidence",
                &["--escalate-below", "0.8", "--next-model", "big.gguf"][..],
            ),
            (
                "--next-model",
                &["--escalate-below", "0.8", "--raw-confidence"],
            ),
        ] {
            let why = plan_of(args).unwrap_err();
            assert!(why.contains(missing), "{why}");
        }
        for wrong in ["0", "1", "1.5", "-0.1", "NaN", "inf", "x"] {
            let threshold = format!("--escalate-below={wrong}");
            let args = [&threshold, "--raw-confidence", "--next-model", "big.gguf"];
            assert!(plan_of(&args).is_err(), "threshold {wrong} was accepted");
        }
        let plan = plan_of(&[
            "--escalate-below",
            "0.8",
            "--raw-confidence",
            "--next-model",
            "big.gguf",
            "--next-model-name",
            "big",
        ])
        .unwrap()
        .unwrap();
        assert_eq!(plan.policy.threshold, 0.8);
        assert_eq!(plan.name, "small.gguf", "no such file: the text itself");
        assert!(matches!(plan.reading, Reading::Raw));
        assert!(matches!(plan.next, Next::Named { name, .. } if name == "big"));
    }

    /// One way to read confidence, one way to choose the second model, and names that are safe to print (CWE-117).
    #[test]
    fn escalation_choices_do_not_contradict_each_other() {
        let base = ["--escalate-below", "0.8", "--raw-confidence"];
        let with = |extra: &[&str]| plan_of(&[&base[..], extra].concat());
        let by_score = [
            "--next-models-dir",
            "m",
            "--next-benchmark",
            "gsm8k",
            "--next-min",
            "0.5",
            "--next-key",
            KEY,
            "--next-results",
            "/r",
        ];
        assert!(with(&["--next-model", "b.gguf", "--temps", "t.json"]).is_err());
        assert!(with(&[&by_score[..], &["--next-model", "b.gguf"]].concat()).is_err());
        assert!(
            with(&["--next-models-dir", "m", "--next-min", "0.5"]).is_err(),
            "no benchmark"
        );
        assert!(
            with(&["--next-models-dir", "m", "--next-benchmark", "gsm8k"]).is_err(),
            "no minimum"
        );
        for name in ["", "a b", "a\nb", "\u{1b}[31m", &"x".repeat(129)] {
            assert!(
                with(&["--next-model", "b.gguf", "--next-model-name", name]).is_err(),
                "{name:?}"
            );
            assert!(
                with(&["--next-model", "b.gguf", "--model-name", name]).is_err(),
                "{name:?}"
            );
        }
        // The key must be a key and the results folder absolute, as for the runtime's pick route.
        for (option, wrong) in [
            ("--next-key", "abc"),
            ("--next-key", ""),
            ("--next-results", "r"),
            ("--next-results", ""),
        ] {
            let mut args = by_score.to_vec();
            let at = args.iter().position(|a| *a == option).unwrap() + 1;
            args[at] = wrong;
            assert!(with(&args).is_err(), "{option} {wrong:?} was accepted");
        }
        let extra = [
            "--next-min-items",
            "50",
            "--next-max-age-days",
            "3",
            "--next-confident",
            "--next-hardware",
            "cpu",
        ];
        let plan = with(&[&by_score[..], &extra].concat()).unwrap().unwrap();
        let Next::ByScore(s) = plan.next else {
            panic!("a choice by score was asked for");
        };
        assert_eq!((s.ask.benchmark.as_str(), s.ask.min), ("gsm8k", 0.5));
        assert_eq!((s.ask.min_items, s.ask.max_age_days), (Some(50), Some(3)));
        assert_eq!(s.ask.confident, Some(true));
        assert_eq!(s.ask.hardware.as_deref(), Some("cpu"));
        assert!(s.now > 1_700_000_000, "the age limit needs the real time");
    }
}
