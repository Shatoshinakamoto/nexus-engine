// Style lints allowed crate-wide (decided 2026-12-19 when CI clippy became blocking):
// - needless_range_loop: kernel and tensor loops index several arrays with one counter; iterator zips read worse.
// - neg_cmp_op_on_partial_ord: `!(a > b)` is used on purpose so NaN takes the safe branch.
// - result_large_err / large_enum_variant: error and route enums are built once per request, not in hot loops.
//
// Security references in this file: NIST SP 800-53 SI, OWASP ASVS L2, CWE-209, CWE-22, CWE-20, CWE-345, CWE-400, CWE-436 (cited in the comments below).
#![allow(
    clippy::needless_range_loop,
    clippy::neg_cmp_op_on_partial_ord,
    clippy::result_large_err,
    clippy::large_enum_variant
)]
// =============================================================================
// File: crates/nexus-ollama/src/main.rs
// Purpose: CLI entrypoint for `nexus-ollama` — local Ollama store discovery,
//          GGUF/safetensors/Ollama/`.nexus` inspection, unified `.nexus` v1
//          streaming compilation, and deterministic synthetic fixture builder.
// Commands:
//   - `nexus-ollama list [--models-dir <dir>]`
//   - `nexus-ollama inspect <source> [--models-dir <dir>]`
//   - `nexus-ollama compile <source> --output <model.nexus> [--policy ...] [--group-size 128] [--verify-digest]`
//   - `nexus-ollama synth --arch transformer|moe|mamba|hybrid --output <path>`
//   - `nexus-ollama dbrt-pack <source> --output <model.dbrt> [--transcode q8_0] [--models-dir <dir>]`
//   - `nexus-ollama dbrt-unpack <model.dbrt> --output <model.nexus>`
//   - `nexus-ollama dbrt-verify <model.dbrt>`  (DBRT-NX-1, see crates/nexus-ollama/src/dbrt.rs)
// Trust Boundaries: CLI paths, model tags, and untrusted binary files.
// Security Controls:
//   - NIST SP 800-53 SI-10 (Input Validation) & SI-11 (Structured Error Handling).
//   - OWASP ASVS L2 V5.1 / V7.4 / V12.3: Clean structured error output without
//     stack traces (`CWE-209`); delegates path-traversal & digest verification
//     (`CWE-22`, `FIPS 180-4`) to library modules.
// Dependencies: `clap`, `serde_json`, `nexus_ollama`.
// =============================================================================

use clap::{Parser, Subcommand};
use nexus_ollama::{
    build_synthetic_hybrid_safetensors, build_synthetic_mamba_safetensors,
    build_synthetic_moe_safetensors, build_synthetic_ollama_store,
    build_synthetic_transformer_gguf, classify_gguf, classify_safetensors, compile_auto_format,
    discover_models_dir, list_ollama_models, list_unavailable_ollama_models, resolve_ollama_model,
    sniff_container_file, CompileOptions, ContainerKind, GgufFile, OutputContainerFormat,
    QuantPolicy, SafetensorsModel, UniversalContainer,
};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;

#[derive(Parser, Debug)]
#[command(
    name = "nexus-ollama",
    author = "NEXUS Engine Contributors",
    version = "0.1.0",
    about = "Unified Ollama / GGUF / safetensors model inspector and .nexus / .nxm binary compiler"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// List locally downloaded Ollama models and blob metadata
    List {
        /// Optional override for Ollama models root directory (defaults to OLLAMA_MODELS / ~/.ollama/models)
        #[arg(long)]
        models_dir: Option<PathBuf>,
    },

    /// List models downloaded by LM Studio (GGUF files, vision projectors, safetensors folders); read-only (MA-27)
    ListLmstudio {
        /// LM Studio models folder (defaults to LMSTUDIO_MODELS, ~/.lmstudio/models, ~/.cache/lm-studio/models)
        #[arg(long)]
        models_dir: Option<PathBuf>,
    },

    /// Inspect an Ollama tag/store directory, .gguf file, .safetensors checkpoint, or .nexus / .nxm container
    Inspect {
        /// Source path (.gguf, .safetensors, .nexus, .nxm, Ollama store dir) or Ollama model tag (e.g. llama3:8b)
        source: String,

        /// Optional override for Ollama models root directory
        #[arg(long)]
        models_dir: Option<PathBuf>,
    },

    /// DBRT-NX-1: write any model the engine can run (.nexus, .nxm, .dbrt, .gguf, .safetensors file or folder,
    /// `ollama:<name:tag>`) as a `.dbrt` database-runtime container. Tensor bytes are copied unchanged; tensors the
    /// engine cannot run as stored (K-quants, BF16, ...) are transcoded with --transcode first
    DbrtPack {
        /// Source: model path or `ollama:<name:tag>`
        source: String,
        /// Output `.dbrt` file
        #[arg(short, long)]
        output: PathBuf,
        /// Policy for tensors the engine cannot run as stored (GGUF / safetensors sources only): q8_0, q4_0, f16
        #[arg(long, default_value = "q8_0")]
        transcode: String,
        /// Optional override for the Ollama models root directory (`ollama:` sources)
        #[arg(long)]
        models_dir: Option<PathBuf>,
    },

    /// DBRT-NX-1: write a `.dbrt` model back out as a `.nexus` v1 file (same manifest and tensor bytes)
    DbrtUnpack {
        /// Input `.dbrt` file
        input: PathBuf,
        /// Output `.nexus` file
        #[arg(short, long)]
        output: PathBuf,
    },

    /// DBRT-NX-1: check a `.dbrt` model's header, extents, manifest and every tensor's SHA-256 (exit 1 on failure)
    DbrtVerify {
        /// Input `.dbrt` file
        input: PathBuf,
    },

    /// Compile an Ollama model, .gguf file, or .safetensors checkpoint into a unified .nexus v1 or .nxm v2 container
    Compile {
        /// Source path (.gguf, .safetensors, Ollama store dir) or Ollama model tag
        source: String,

        /// Output path for the compiled .nexus or .nxm binary file
        #[arg(short, long)]
        output: PathBuf,

        /// Optional override for Ollama models root directory
        #[arg(long)]
        models_dir: Option<PathBuf>,

        /// Quantization policy: q8_0, q4_0, f16, ternary-hybrid, ternary-all.
        /// The ternary policies suit only models that were trained for ternary weights
        #[arg(long, default_value = "q8_0")]
        policy: String,

        /// Output container format: auto (by output extension), nexus-v1, or nxm-v2
        #[arg(long, default_value = "auto")]
        format: String,

        /// Column group size for 1.58-bit grouped ternary Absmean scaling
        #[arg(long, default_value_t = 128)]
        group_size: usize,

        /// Verify SHA-256 blob digest before compiling Ollama store models (FIPS 180-4)
        #[arg(long, default_value_t = false)]
        verify_digest: bool,

        /// llama.cpp vision projector (`mmproj-*.gguf`, a `clip` GGUF) to convert with a `.gguf` source, so the
        /// model accepts images. Ollama models pick up their own projector layer without this flag.
        #[arg(long)]
        mmproj: Option<PathBuf>,

        /// DRV-15: stop before the drive holding the output would keep less than N GiB free (checked at the start,
        /// before the final copy and every 4 GiB)
        #[arg(long)]
        min_free_gib: Option<u64>,
        /// DRV-15: pause writes for 5 s when the write speed falls under half its early speed (cache full)
        #[arg(long, default_value_t = false)]
        write_slowdown_pause: bool,
        /// DRV-15: automatic throttle for long constant writes (80 % stepping toward 50 % of the learned peak,
        /// with full-speed bursts)
        #[arg(long, default_value_t = false)]
        auto_throttle: bool,
        /// DRV-15: highest throttled level, percent of the learned peak (10..=95; default 80)
        #[arg(long)]
        throttle_high_pct: Option<u8>,
        /// DRV-15: lowest throttled level, percent of the learned peak (10..=95; default 50)
        #[arg(long)]
        throttle_low_pct: Option<u8>,
        /// DRV-14: pause briefly while the machine's free RAM stays under --min-free-ram-pct or its CPU stays
        /// over 95 % busy, so other programs keep room
        #[arg(long, default_value_t = false)]
        resource_guard: bool,
        /// DRV-14: free-RAM floor for --resource-guard, percent of installed RAM (1..=50; default 10)
        #[arg(long)]
        min_free_ram_pct: Option<u8>,
        /// DRV-14: also read GPU load and power for the report (driver counters only: no GPU device is created
        /// and no GPU work is submitted). Off by default
        #[arg(long, default_value_t = false)]
        resource_gpu: bool,
        /// DRV-14: with --resource-guard and --resource-gpu, also pause while the busiest GPU stays over this
        /// percent busy (50..=100; default: report only, never pause)
        #[arg(long)]
        max_gpu_pct: Option<u8>,
    },

    /// Compile a text model into the native .nxm v2 8-segment container (UNX-CON-13).
    /// SEG 2 stores per-tensor dual payloads: the native-quant encoded payload (P2
    /// executor decodes it) plus a dequantized F16 companion (HF-style readers
    /// decode it today). SEG 0 carries the honest fidelity report.
    CompileNxm {
        /// Source .gguf file or .safetensors file/directory path
        source: PathBuf,

        /// Output .nxm v2 path (MUST end with `.nxm`)
        #[arg(short, long)]
        output: PathBuf,

        /// Quantization policy: q8_0, q4_0, ternary-hybrid, ternary-all.
        /// The ternary policies suit only models that were trained for ternary weights
        #[arg(long, default_value = "q8_0")]
        policy: String,

        /// SEG 2 column group size for 1.58-bit grouped ternary Absmean scaling
        #[arg(long, default_value_t = 128)]
        group_size: usize,

        /// Total on-disk file size cap in bytes (default 64 MiB for the reader-cap;
        /// SEG 2 dual-storage estimated at ~2x so a model must be <~32 MiB weights)
        #[arg(long)]
        max_bytes: Option<u64>,

        /// Optional fit card (`nexus-fit --card model ... --out card.json`, RTM-4) to embed in SEG 0 as `fit_card`.
        /// Read with a 64 KiB cap; must be a `nexus-fit-card-v1` JSON object.
        #[arg(long)]
        fit_card: Option<PathBuf>,
    },

    /// Generate a deterministic synthetic model fixture for end-to-end compilation & runtime testing
    Synth {
        /// Target architecture: transformer, moe, mamba, hybrid
        #[arg(long)]
        arch: String,

        /// Output file (.gguf) or directory path
        #[arg(short, long)]
        output: PathBuf,
    },

    /// DRV-8: print the temperature and health of the drive holding PATH as JSON (read-only; no administrator rights
    /// are requested: readings Windows or Linux refuse say "not_permitted")
    DriveHealth {
        /// Any file or folder on the drive to read
        path: PathBuf,
    },

    /// DRV-14/DIAG-2: print one reading of GPU load and power as JSON (Linux sysfs, nvidia-smi, Windows
    /// performance counters). Reads driver counters only: no GPU device is created and no GPU work is submitted
    GpuRead,

    /// DRV-16 follow-up: read FILES front to back in blocks, timing and hashing every read, to find drive stalls
    /// (reads at or over --stall-ms) and, with --compare, blocks that read differently from an earlier pass.
    /// Read-only. Use files larger than RAM or not read recently, so blocks come from the drive, not the cache
    DriveLatency {
        /// Block size in MiB (1..=64)
        #[arg(long, default_value_t = 8)]
        block_mib: u32,
        /// A read taking at least this many ms is a stall (10..=60000)
        #[arg(long, default_value_t = 1000)]
        stall_ms: u64,
        /// Stop after this many GiB (0 = all; at most 262,144 blocks)
        #[arg(long, default_value_t = 0)]
        max_gib: u64,
        /// An earlier drive-latency report (from --out) to compare block by block
        #[arg(long)]
        compare: Option<PathBuf>,
        /// Write the full report (every block's time and SHA-256) to this new file (refused if it exists)
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },

    /// DRV-16 follow-up: write and check a seeded pattern in RAM from several threads, with no drive involved, to
    /// test memory under the same kind of load as slice-run. Refuses a size that would page. Not a replacement
    /// for MemTest86/TestMem5 (user-mode, only memory this process gets)
    MemSoak {
        /// RAM to test in GiB (1..=1024), split across --workers
        #[arg(long, default_value_t = 8)]
        gib: u64,
        /// Threads, each with its own buffer (1..=64)
        #[arg(long, default_value_t = 4)]
        workers: u32,
        /// Minutes to run (1..=1440)
        #[arg(long, default_value_t = 10)]
        minutes: u64,
        /// Write the report to this new file (refused if it exists)
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// DRV-10: re-check model files against a local SHA-256 ledger (first run records a baseline). Exits non-zero
    /// when a file changed on the drive without being written, or a read came back different once
    IntegrityCheck {
        /// Ledger file (created when missing), e.g. A:\nexus-tests\integrity-ledger.json
        #[arg(long)]
        ledger: PathBuf,
        /// Skip files checked within this many days (0 = always re-hash)
        #[arg(long, default_value_t = 7)]
        max_age_days: u64,
        /// Model files to check (each shard of a split model)
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },

    /// DIAG-2/3: run COMMAND and measure the CPU package energy it used (Linux RAPL; Windows and macOS report
    /// "not_available"). Prints a JSON report to stderr and, with --out, writes it to a new file. Never asks for
    /// administrator rights: a root-only counter is reported as "not_permitted".
    EnergyMeasure {
        /// Write the JSON report to this new file (refused if it exists), e.g. a HistoryTest run's results/energy.json
        #[arg(long)]
        out: Option<PathBuf>,
        /// Tokens the command generated, to report joules per token
        #[arg(long)]
        tokens: Option<u64>,
        /// How often to read the counter in milliseconds (100..=60000; it must be read before it wraps)
        #[arg(long, default_value_t = 1000)]
        interval_ms: u64,
        /// The command and its arguments (run directly, never through a shell)
        #[arg(trailing_var_arg = true, required = true)]
        command: Vec<String>,
    },

    // ==== Big-model slicing and fusing (`big_model`, 2026-11-29) ====
    /// Plan forward-order slices of a GGUF (single or split) or a linked `.nxm` composite
    SlicePlan {
        /// First shard (`*-00001-of-0000N.gguf`), a single `.gguf`, or a `.nxm` v2.1 composite
        #[arg(long)]
        model: PathBuf,
        /// Slice cap in MiB
        #[arg(long, default_value_t = 2048)]
        max_slice_mib: u64,
        /// Component store root for a `.nxm` (default: its directory)
        #[arg(long)]
        store: Option<PathBuf>,
        /// Component id inside a `.nxm` composite (default: the first GGUF backbone)
        #[arg(long)]
        component: Option<String>,
        /// Approved root for the composite's linked files, `alias=DIR` (repeatable)
        #[arg(long = "root", value_name = "ALIAS=DIR")]
        roots: Vec<String>,
        /// Write the full plan JSON here (must not exist; stdout gets a summary)
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Load every slice under a RAM budget with dynamic re-slicing; report measurements
    SliceRun {
        /// First shard, a single `.gguf`, or a `.nxm` v2.1 composite
        #[arg(long)]
        model: PathBuf,
        /// RAM budget in MiB, or `auto` (a fraction of measured free RAM)
        #[arg(long, default_value = "auto")]
        budget: String,
        /// Fraction of free RAM used by `--budget auto` (0.01..=0.95)
        #[arg(long, default_value_t = 0.5)]
        auto_fraction: f64,
        /// Concurrent slice workers (1..=64)
        #[arg(long, default_value_t = 4)]
        workers: usize,
        /// Sweeps over the whole model (1..=16); 2 or more checks determinism
        #[arg(long, default_value_t = 2)]
        sweeps: usize,
        /// Keep at least this much RAM free (MiB); below it slices shrink at run time
        #[arg(long, default_value_t = 4096)]
        min_free_mib: u64,
        /// Elements decoded per tensor part; 0 decodes every weight
        #[arg(long, default_value_t = 65536)]
        spot_elements: usize,
        /// Slice cap in MiB (default: budget / (workers + 1))
        #[arg(long)]
        max_slice_mib: Option<u64>,
        /// Stop each sweep after N slices (quick checks)
        #[arg(long)]
        limit_slices: Option<usize>,
        /// Seconds to wait for free RAM when a slice is already at its smallest size
        #[arg(long, default_value_t = 30)]
        pressure_wait_s: u64,
        /// Drive safeguard DRV-1: cap sustained reads at this many MiB/s (1..=65536; default: no cap)
        #[arg(long)]
        read_rate_mib: Option<u64>,
        /// Drive safeguard DRV-2: pause reads briefly when read speed falls under half of its early speed
        #[arg(long)]
        slowdown_cooldown: bool,
        /// Drive safeguard DRV-3: record a warning once a run has read this many GiB
        #[arg(long)]
        read_volume_warn_gib: Option<u64>,
        /// Drive safeguard DRV-4: use one ordered reader when the model is on a spinning disk (Linux and Windows detection)
        #[arg(long)]
        hdd_single_reader: bool,
        /// Drive safeguard DRV-13: automatic throttle for long constant reads (80 % stepping toward 50 % of the
        /// learned peak, with full-speed bursts)
        #[arg(long)]
        auto_throttle: bool,
        /// DRV-13: highest throttled level, percent of the learned peak (10..=95; default 80)
        #[arg(long)]
        throttle_high_pct: Option<u8>,
        /// DRV-13: lowest throttled level, percent of the learned peak (10..=95; default 50)
        #[arg(long)]
        throttle_low_pct: Option<u8>,
        /// DRV-14: pause briefly while the machine's free RAM stays under --min-free-ram-pct or its CPU stays
        /// over 95 % busy, so other programs keep room
        #[arg(long, default_value_t = false)]
        resource_guard: bool,
        /// DRV-14: free-RAM floor for --resource-guard, percent of installed RAM (1..=50; default 10)
        #[arg(long)]
        min_free_ram_pct: Option<u8>,
        /// DRV-14: also read GPU load and power for the report (driver counters only: no GPU device is created
        /// and no GPU work is submitted). Off by default
        #[arg(long, default_value_t = false)]
        resource_gpu: bool,
        /// DRV-14: with --resource-guard and --resource-gpu, also pause while the busiest GPU stays over this
        /// percent busy (50..=100; default: report only, never pause)
        #[arg(long)]
        max_gpu_pct: Option<u8>,
        /// DRV-8: read the drive temperature every 30 s and pause while it is at or above --drive-hot-c
        /// (opt-in; no administrator rights are requested)
        #[arg(long, default_value_t = false)]
        drive_health: bool,
        /// DRV-8: temperature limit in °C for --drive-health (30..=100; default the drive's warning level - 5, else 70)
        #[arg(long)]
        drive_hot_c: Option<i32>,
        /// Component store root for a `.nxm` (default: its directory)
        #[arg(long)]
        store: Option<PathBuf>,
        /// Component id inside a `.nxm` composite (default: the first GGUF backbone)
        #[arg(long)]
        component: Option<String>,
        /// Approved root for the composite's linked files, `alias=DIR` (repeatable)
        #[arg(long = "root", value_name = "ALIAS=DIR")]
        roots: Vec<String>,
        /// Write the full report JSON here (must not exist; stdout gets a summary)
        #[arg(long)]
        out: Option<PathBuf>,
        /// BENCH-4: also write the standard benchmark metrics file here (must not exist)
        #[arg(long)]
        metrics_out: Option<PathBuf>,
    },

    /// Stream a linear / SLERP weight merge of two same-architecture GGUF shard sets
    SliceFuse {
        /// Model A (first shard or single `.gguf`); its metadata and shard layout are kept
        #[arg(long)]
        a: PathBuf,
        /// Model B (first shard or single `.gguf`); must match A tensor for tensor
        #[arg(long)]
        b: PathBuf,
        /// New output directory (must not exist)
        #[arg(long)]
        out_dir: PathBuf,
        /// `linear` or `slerp`
        #[arg(long, default_value = "linear")]
        method: String,
        /// Interpolation weight toward B (0..=1)
        #[arg(long, default_value_t = 0.5)]
        t: f32,
        /// Output type for matrices: q8_0, q4_0 or f16
        #[arg(long, default_value = "q8_0")]
        out_type: String,
        /// Worker threads (1..=64)
        #[arg(long, default_value_t = 8)]
        workers: usize,
        /// Elements per worker chunk
        #[arg(long, default_value_t = 4194304)]
        chunk_elements: usize,
        /// Stop after N tensors (writes `partial-*` files)
        #[arg(long)]
        limit_tensors: Option<usize>,
        /// Continue into an existing --out-dir: keep complete shards, rewrite the rest
        #[arg(long, default_value_t = false)]
        resume: bool,
        /// Write the full report JSON here (must not exist; stdout gets a summary)
        #[arg(long)]
        report: Option<PathBuf>,
        /// DRV-7: stop before a shard (and every 4 GiB) when the output drive would keep less than N GiB free
        #[arg(long)]
        min_free_gib: Option<u64>,
        /// DRV-7: pause writes for 5 s when the write speed falls under half its early speed (cache full)
        #[arg(long, default_value_t = false)]
        write_slowdown_pause: bool,
        /// DRV-13: automatic throttle for long constant writes (80 % stepping toward 50 % of the learned peak,
        /// with full-speed bursts)
        #[arg(long, default_value_t = false)]
        auto_throttle: bool,
        /// DRV-13: highest throttled level, percent of the learned peak (10..=95; default 80)
        #[arg(long)]
        throttle_high_pct: Option<u8>,
        /// DRV-13: lowest throttled level, percent of the learned peak (10..=95; default 50)
        #[arg(long)]
        throttle_low_pct: Option<u8>,
        /// DRV-14: pause briefly while the machine's free RAM stays under --min-free-ram-pct or its CPU stays
        /// over 95 % busy, so other programs keep room
        #[arg(long, default_value_t = false)]
        resource_guard: bool,
        /// DRV-14: free-RAM floor for --resource-guard, percent of installed RAM (1..=50; default 10)
        #[arg(long)]
        min_free_ram_pct: Option<u8>,
        /// DRV-14: also read GPU load and power for the report (driver counters only: no GPU device is created
        /// and no GPU work is submitted). Off by default
        #[arg(long, default_value_t = false)]
        resource_gpu: bool,
        /// DRV-14: with --resource-guard and --resource-gpu, also pause while the busiest GPU stays over this
        /// percent busy (50..=100; default: report only, never pause)
        #[arg(long)]
        max_gpu_pct: Option<u8>,
    },

    /// Verify a `.nxm` v2.1 composite container's RFC 8785 JCS directory, ECDSA P-256 signature, and optional linked payloads (`UNX-P2`)
    CompositeVerify {
        /// Path to the `.nxm` v2.1 composite container file
        path: PathBuf,

        /// Also verify external linked payload SHA-256 digests under their parent directory
        #[arg(long, default_value_t = true)]
        verify_linked: bool,

        /// Component store root holding the blobs and the anti-rollback ledger
        /// (default: the container's own directory). Pass the same `--store` the
        /// mutating commands used, or an older copy of a composite is not refused.
        #[arg(long)]
        store: Option<PathBuf>,
        /// Approved root for linked components, as `alias=DIR` (repeatable).
        /// Linked paths resolve only inside these directories (`UNX-SEC-02`, `CWE-22`).
        #[arg(long = "root", value_name = "ALIAS=DIR")]
        roots: Vec<String>,
    },

    // ==== `.nxm` v2.1 compose operations (`UNX-CMP-02`, page 05 §6) ====
    // Components are given as JSON files (see `ComponentAddInput`); composite
    // stores live in their own directory (`--store`). All operations are
    // non-destructive generation appends unless noted.
    /// Create a `.nxm` v2.1 composite from a JSON components file (`UNX-CMP-02`)
    CompositeCreate {
        /// Output `.nxm` composite path
        #[arg(short, long)]
        output: PathBuf,
        /// Composite file UUID (v4 shape), e.g. 01234567-89ab-4cde-8f01-23456789abcd
        #[arg(long)]
        uuid: String,
        /// JSON file holding an array of component inputs
        #[arg(long)]
        components: PathBuf,
        /// Component store root directory
        #[arg(long)]
        store: PathBuf,
        /// Optional 32-byte private key as 64 hex characters (enables P-256 signing)
        #[arg(long)]
        key_hex: Option<String>,
        /// Approved root for linked components, as `alias=DIR` (repeatable).
        /// Linked paths resolve only inside these directories (`UNX-SEC-02`, `CWE-22`).
        #[arg(long = "root", value_name = "ALIAS=DIR")]
        roots: Vec<String>,
    },

    /// Add a component generation to a `.nxm` v2.1 composite (`UNX-CMP-02`)
    CompositeAdd {
        /// Path to the `.nxm` v2.1 composite container file
        path: PathBuf,
        /// JSON file holding one component input
        #[arg(long)]
        component: PathBuf,
        /// Component store root directory
        #[arg(long)]
        store: PathBuf,
        /// Optional 32-byte private key as 64 hex characters
        #[arg(long)]
        key_hex: Option<String>,
        /// Approved root for linked components, as `alias=DIR` (repeatable).
        /// Linked paths resolve only inside these directories (`UNX-SEC-02`, `CWE-22`).
        #[arg(long = "root", value_name = "ALIAS=DIR")]
        roots: Vec<String>,
    },

    /// Remove a component in a new generation (`UNX-CMP-02`; bytes stay until compact)
    CompositeRemove {
        /// Path to the `.nxm` v2.1 composite container file
        path: PathBuf,
        /// Id of the component to remove
        #[arg(long)]
        component_id: String,
        /// Component store root directory
        #[arg(long)]
        store: PathBuf,
        /// Optional 32-byte private key as 64 hex characters
        #[arg(long)]
        key_hex: Option<String>,
    },

    /// Replace a component (removal + addition in one generation, page 05 §6.4)
    CompositeReplace {
        /// Path to the `.nxm` v2.1 composite container file
        path: PathBuf,
        /// Id of the component to replace
        #[arg(long)]
        component_id: String,
        /// JSON file holding the replacement component input
        #[arg(long)]
        replacement: PathBuf,
        /// Component store root directory
        #[arg(long)]
        store: PathBuf,
        /// Optional 32-byte private key as 64 hex characters
        #[arg(long)]
        key_hex: Option<String>,
    },

    /// Roll back to the previous generation non-destructively (`UNX-CMP-02`)
    CompositeRollback {
        /// Path to the `.nxm` v2.1 composite container file
        path: PathBuf,
        /// Component store root directory
        #[arg(long)]
        store: PathBuf,
        /// Optional 32-byte private key as 64 hex characters
        #[arg(long)]
        key_hex: Option<String>,
    },

    /// Rewrite the composite without unreferenced bytes (`UNX-CMP-02`)
    CompositeCompact {
        /// Path to the `.nxm` v2.1 composite container file
        path: PathBuf,
        /// Component store root directory
        #[arg(long)]
        store: PathBuf,
    },

    /// Write packed components back out with their original digests (no lock-in, page 05 §9)
    CompositeUnpack {
        /// Path to the `.nxm` v2.1 composite container file
        path: PathBuf,
        /// Directory to write the unpacked component files into
        #[arg(long)]
        output_dir: PathBuf,
        /// Component store root directory
        #[arg(long)]
        store: PathBuf,
    },

    /// Export the binding and pipeline tables as a JSON data file (`UNX-CMP-08`)
    CompositePipelinesExport {
        /// Path to the `.nxm` v2.1 composite container file
        path: PathBuf,
        /// Output JSON file for the pipeline export
        #[arg(short, long)]
        output: PathBuf,
    },

    /// Import a pipeline export into a composite as a new generation (`UNX-CMP-08`)
    CompositePipelinesImport {
        /// Path to the `.nxm` v2.1 composite container file
        path: PathBuf,
        /// JSON pipeline export file (written by CompositePipelinesExport)
        #[arg(long)]
        export: PathBuf,
        /// Component store root directory
        #[arg(long)]
        store: PathBuf,
        /// Optional 32-byte private key as 64 hex characters
        #[arg(long)]
        key_hex: Option<String>,
    },

    /// Report linked components as verified / missing / changed (`UNX-CMP-05`)
    CompositeCheckLinks {
        /// Path to the `.nxm` v2.1 composite container file
        path: PathBuf,
        /// Component store root directory
        #[arg(long)]
        store: PathBuf,
    },

    /// One-step import of a Hub / Diffusers folder as a composite (`UNX-CMP-04`)
    CompositeImportFolder {
        /// The model folder to import (top-level files are classified)
        #[arg(long)]
        folder: PathBuf,
        /// Output `.nxm` v2.1 composite container file
        #[arg(short, long)]
        output: PathBuf,
        /// Lowercase UUID for the new composite
        #[arg(long)]
        uuid: String,
        /// Component store root directory
        #[arg(long)]
        store: PathBuf,
        /// Optional 32-byte private key as 64 hex characters
        #[arg(long)]
        key_hex: Option<String>,
    },

    /// Report the integrity state of any container file (`UNX-CON-04`)
    CompositeIntegrityState {
        /// Path to the container file (composite, `.nexus` v1 or anything else)
        path: PathBuf,
        /// Component store root directory
        #[arg(long)]
        store: PathBuf,
    },

    /// Enable the parity section for one packed blob (`UNX-CON-11`)
    CompositeParityEnable {
        /// Path to the `.nxm` v2.1 composite container file
        path: PathBuf,
        /// sha256 of the packed blob
        #[arg(long)]
        blob_sha256: String,
        /// Component store root directory
        #[arg(long)]
        store: PathBuf,
    },

    /// Check the parity of one packed blob and report damage (`UNX-CON-11`)
    CompositeParityCheck {
        /// Path to the `.nxm` v2.1 composite container file
        path: PathBuf,
        /// sha256 of the packed blob
        #[arg(long)]
        blob_sha256: String,
        /// Component store root directory
        #[arg(long)]
        store: PathBuf,
    },

    /// Repair damaged chunks of one packed blob from its parity (`UNX-CON-11`)
    CompositeParityRepair {
        /// Path to the `.nxm` v2.1 composite container file
        path: PathBuf,
        /// sha256 of the packed blob
        #[arg(long)]
        blob_sha256: String,
        /// Component store root directory
        #[arg(long)]
        store: PathBuf,
    },

    /// Add a legacy `.nexus` v1 file as a bit-for-bit passthrough component (`UNX-CON-10`)
    CompositeAddV1Passthrough {
        /// Path to the `.nxm` v2.1 composite container file
        path: PathBuf,
        /// Path to the legacy `.nexus` v1 file
        v1_file: PathBuf,
        /// Id for the passthrough component
        #[arg(long)]
        component_id: String,
        /// Component store root directory
        #[arg(long)]
        store: PathBuf,
        /// Optional 32-byte private key as 64 hex characters
        #[arg(long)]
        key_hex: Option<String>,
    },

    /// Derive views onto parts of a safetensors blob (`UNX-CON-06`)
    CompositeView {
        /// Path to the `.safetensors` blob file (single or sharded)
        path: PathBuf,
        /// JSON ViewSpec, e.g. {"tensor_prefixes":["model.layers"],"strip_prefix":"model."}
        #[arg(long)]
        view: String,
    },

    /// List the named encoding registry with size classes and passthrough rules (`UNX-FMT-12`)
    CompositeEncodingRegistry,

    /// Report how a container format is stored (`UNX-CON-10`)
    CompositePassthrough {
        /// Path to the container file (composite, `.nexus` v1 or anything else)
        path: PathBuf,
    },

    /// Begin a verified, resumable download into the store (`UNX-CMP-07`)
    CompositeDownloadBegin {
        /// Expected sha256 of the complete download (64 lowercase hex)
        #[arg(long)]
        sha256: String,
        /// Expected total byte length
        #[arg(long)]
        byte_len: u64,
        /// Component store root directory
        #[arg(long)]
        store: PathBuf,
    },

    /// Append a chunk file to an in-progress download (`UNX-CMP-07`)
    CompositeDownloadAppend {
        /// Expected sha256 of the complete download (session key)
        #[arg(long)]
        sha256: String,
        /// File whose bytes are appended as the next chunk
        #[arg(long)]
        chunk_file: PathBuf,
        /// Expected total byte length (must match the session)
        #[arg(long)]
        byte_len: u64,
        /// Component store root directory
        #[arg(long)]
        store: PathBuf,
    },

    /// Verify and land a finished download into the store (`UNX-CMP-07`)
    CompositeDownloadFinish {
        /// Expected sha256 of the complete download (session key)
        #[arg(long)]
        sha256: String,
        /// Expected total byte length (must match the session)
        #[arg(long)]
        byte_len: u64,
        /// Component store root directory
        #[arg(long)]
        store: PathBuf,
    },

    /// Abort a download and discard the partial bytes (`UNX-CMP-07`)
    CompositeDownloadAbort {
        /// Expected sha256 of the complete download (session key)
        #[arg(long)]
        sha256: String,
        /// Expected total byte length (must match the session)
        #[arg(long)]
        byte_len: u64,
        /// Component store root directory
        #[arg(long)]
        store: PathBuf,
    },

    /// One-step import of an Ollama model as a composite (`UNX-CMP-04`)
    CompositeImportOllama {
        /// The local Ollama store root (contains `manifests/` and `blobs/`)
        #[arg(long)]
        store_root: PathBuf,
        /// The model reference to import, for example `llama3.2-vision:11b`
        #[arg(long)]
        model_ref: String,
        /// Output `.nxm` v2.1 composite container file
        #[arg(short, long)]
        output: PathBuf,
        /// Lowercase UUID for the new composite
        #[arg(long)]
        uuid: String,
        /// Component store root directory
        #[arg(long)]
        store: PathBuf,
        /// Optional 32-byte private key as 64 hex characters
        #[arg(long)]
        key_hex: Option<String>,
    },
}

fn main() -> ExitCode {
    // Windows defaults to a 1 MiB main-thread stack, which clap's 25+ subcommand
    // parser exceeds in debug builds. Run CLI parsing and dispatch on an 8 MiB
    // stack so behavior matches Linux/macOS across debug and release builds.
    std::thread::Builder::new()
        .name("nexus-ollama-cli".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(cli_main)
        .expect("spawn CLI thread")
        .join()
        .unwrap_or(ExitCode::FAILURE)
}

fn cli_main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return if e.use_stderr() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            };
        }
    };

    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // SECURITY: Emit concise error without stack traces or sensitive internals (CWE-209).
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> nexus_ollama::Result<()> {
    match cli.command {
        Commands::DriveHealth { path } => {
            let h = nexus_ollama::drive_health::read(&path);
            println!("{}", serde_json::to_string_pretty(&h)?);
            Ok(())
        }
        Commands::DriveLatency {
            block_mib,
            stall_ms,
            max_gib,
            compare,
            out,
            files,
        } => {
            use nexus_ollama::stall_probe as sp;
            let cfg = sp::LatencyConfig {
                block_mib,
                stall_ms,
                max_gib,
            };
            // Load the earlier report first so a bad one fails before hours of reading.
            let before = compare.as_deref().map(sp::load_report).transpose()?;
            let rep = sp::drive_latency(&files, &cfg, &|| false)?;
            if let Some(o) = &out {
                write_new_json(o, &rep)?;
            }
            let cmp = before.as_ref().map(|b| sp::compare(b, &rep));
            // The summary leaves out the per-block list (it is in --out).
            let summary = serde_json::json!({
                "schema": rep.schema, "files": rep.files, "bytes_read": rep.bytes_read, "wall_s": rep.wall_s,
                "gib_per_s": rep.gib_per_s, "histogram_ms": {"lt1": rep.histogram[0], "lt10": rep.histogram[1],
                "lt100": rep.histogram[2], "lt1000": rep.histogram[3], "lt5000": rep.histogram[4], "ge5000": rep.histogram[5]},
                "p50_ms": rep.p50_ms, "p99_ms": rep.p99_ms, "max_ms": rep.max_ms, "stalls_total": rep.stalls_total,
                "stall_reread_mismatches": rep.stall_reread_mismatches, "stalls": rep.stalls.iter().take(50).collect::<Vec<_>>(),
                "error": rep.error, "truncated": rep.truncated, "comparison": cmp,
            });
            println!("{}", serde_json::to_string_pretty(&summary)?);
            if rep.error.is_some() || cmp.is_some_and(|c| c.with_stall + c.without_stall > 0) {
                std::process::exit(1);
            }
            Ok(())
        }
        Commands::MemSoak {
            gib,
            workers,
            minutes,
            out,
        } => {
            use nexus_ollama::stall_probe as sp;
            let rep = sp::mem_soak(
                &sp::SoakConfig {
                    gib,
                    workers,
                    minutes,
                },
                &|| false,
            )?;
            if let Some(o) = &out {
                write_new_json(o, &rep)?;
            }
            println!("{}", serde_json::to_string_pretty(&rep)?);
            if rep.errors_total > 0 {
                std::process::exit(1);
            }
            Ok(())
        }
        Commands::GpuRead => {
            println!(
                "{}",
                serde_json::to_string_pretty(&nexus_ollama::gpu_telemetry::read())?
            );
            Ok(())
        }
        Commands::IntegrityCheck {
            ledger,
            max_age_days,
            files,
        } => integrity_check(&ledger, max_age_days, &files),
        Commands::EnergyMeasure {
            out,
            tokens,
            interval_ms,
            command,
        } => energy_measure(out, tokens, interval_ms, &command),
        Commands::ListLmstudio { models_dir } => {
            let models = match nexus_ollama::discover_lmstudio_dir(models_dir.as_deref()) {
                Some(d) => nexus_ollama::list_lmstudio_models(&d)?,
                None => Vec::new(),
            };
            println!("{}", serde_json::to_string_pretty(&models)?);
            Ok(())
        }

        Commands::List { models_dir } => {
            let dir = match discover_models_dir(models_dir.as_deref()) {
                Some(d) => d,
                None => {
                    println!("[]");
                    return Ok(());
                }
            };
            let models = list_ollama_models(&dir)?;
            println!("{}", serde_json::to_string_pretty(&models)?);
            // Cloud models and manifests with missing weights are not convertible; name them on stderr (one JSON
            // object per line) so stdout keeps its array format (MA-26).
            for m in list_unavailable_ollama_models(&dir)? {
                eprintln!("{}", serde_json::json!({"unavailable": m}));
            }
            Ok(())
        }

        Commands::DbrtPack {
            source,
            output,
            transcode,
            models_dir,
        } => {
            let policy = QuantPolicy::from_str(&transcode)?;
            // SECURITY: only engine-runnable policies are accepted for transcoding (allow-list, CWE-20).
            if !matches!(
                policy,
                QuantPolicy::Q8_0 | QuantPolicy::Q4_0 | QuantPolicy::F16
            ) {
                return Err(nexus_ollama::Error::Format(
                    "--transcode must be q8_0, q4_0 or f16".into(),
                ));
            }
            let file = open_any_model(&source, models_dir.as_deref(), policy)?;
            let report = nexus_ollama::write_dbrt(&file, &output)?;
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &serde_json::json!({"written": output.display().to_string(), "report": report})
                )?
            );
            Ok(())
        }

        Commands::DbrtUnpack { input, output } => {
            let m = nexus_ollama::open_dbrt(&input)?;
            // SECURITY: weights are checked before they are copied into a new container (CWE-345).
            m.verify_tensors()?;
            let bytes = nexus_ollama::write_nexus(m.file(), &output)?;
            println!(
                "{}",
                serde_json::json!({"written": output.display().to_string(), "file_bytes": bytes})
            );
            Ok(())
        }

        Commands::DbrtVerify { input } => {
            let m = nexus_ollama::open_dbrt(&input)?;
            m.verify_tensors()?;
            let mf = m.file().manifest();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "verified": true,
                    "format": m.header().format,
                    "file_size_bytes": m.file_size(),
                    "tensors": mf.tensors.len(),
                    "family": mf.architecture.family,
                    "meta": m.header().meta,
                }))?
            );
            Ok(())
        }

        Commands::Inspect { source, models_dir } => {
            let summary = inspect_source(&source, models_dir.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }

        Commands::Compile {
            source,
            output,
            models_dir,
            policy,
            format,
            group_size,
            verify_digest,
            mmproj,
            min_free_gib,
            write_slowdown_pause,
            auto_throttle,
            throttle_high_pct,
            throttle_low_pct,
            resource_guard,
            min_free_ram_pct,
            resource_gpu,
            max_gpu_pct,
        } => {
            // DRV-15 write safeguards: on only when a flag asks for them; the guard is range-checked (CWE-20).
            let write_cfg = nexus_ollama::write_guard::WriteGuardConfig {
                min_free_bytes: min_free_gib.map(|g| g.saturating_mul(1 << 30)),
                slowdown_pause: write_slowdown_pause,
                cooldown_ms: 0,
                auto_throttle: throttle_cfg(auto_throttle, throttle_high_pct, throttle_low_pct),
                resource: resource_cfg(resource_guard, min_free_ram_pct, resource_gpu, max_gpu_pct),
            };
            let write_guard = if write_cfg.min_free_bytes.is_some()
                || write_cfg.slowdown_pause
                || write_cfg.auto_throttle.enabled
                || write_cfg.resource.enabled
                || write_cfg.resource.gpu
            {
                Some(std::sync::Arc::new(
                    nexus_ollama::write_guard::WriteGuard::new(write_cfg)?,
                ))
            } else {
                None
            };
            let _write_scope = write_guard
                .as_ref()
                .map(|g| nexus_ollama::write_guard::enter_scope(std::sync::Arc::clone(g)));
            let parsed_policy = QuantPolicy::from_str(&policy)?;
            let parsed_format = OutputContainerFormat::from_str(&format)?;
            let effective_format = parsed_format.resolve_for_output(&output);
            if group_size == 0 {
                return Err(nexus_ollama::Error::Format(
                    "--group-size must be greater than 0".into(),
                ));
            }
            let opts = CompileOptions {
                policy: parsed_policy,
                group_size,
                verify_digest,
            };
            let manifest = match mmproj {
                // A projector goes with a single GGUF text model; .nxm output is the .nexus v1 file wrapped.
                Some(mm) => {
                    if effective_format != OutputContainerFormat::NexusV1 {
                        return Err(nexus_ollama::Error::Format(
                            "--mmproj currently writes .nexus v1 output only".into(),
                        ));
                    }
                    nexus_ollama::compile_gguf_with_mmproj(Path::new(&source), &mm, &output, &opts)?
                }
                None => compile_auto_format(
                    &source,
                    models_dir.as_deref(),
                    &output,
                    &opts,
                    parsed_format,
                )?,
            };
            let summary = serde_json::json!({
                "output": output.display().to_string(),
                "container_format": effective_format.to_string(),
                "format_version": manifest.format_version,
                "source": manifest.source,
                "architecture": manifest.architecture,
                "layer_count": manifest.layers.len(),
                "tensor_count": manifest.tensors.len(),
                "conversion_report": {
                    "policy": manifest.conversion_report.policy,
                    "total_source_bytes": manifest.conversion_report.total_source_bytes,
                    "total_target_bytes": manifest.conversion_report.total_target_bytes,
                    "compression_ratio": manifest.conversion_report.compression_ratio,
                    "mean_cosine_similarity": manifest.conversion_report.mean_cosine_similarity,
                    "mean_mse": manifest.conversion_report.mean_mse,
                    "ternary_tensor_count": manifest.conversion_report.ternary_tensor_count,
                    "preserved_tensor_count": manifest.conversion_report.preserved_tensor_count,
                },
                "storage_write": write_guard.as_ref().map(|g| g.report()),
            });
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }

        Commands::CompileNxm {
            source,
            output,
            policy,
            group_size,
            max_bytes,
            fit_card,
        } => {
            // RTM-4: optional fit card, size-capped before the read (CWE-400) and shape-checked before compiling.
            let card_json: Option<serde_json::Value> = match &fit_card {
                Some(p) => {
                    let len = std::fs::metadata(p)?.len();
                    if len > nexus_ollama::compile_nxm_v2::MAX_EMBEDDED_FIT_CARD_BYTES as u64 {
                        return Err(nexus_ollama::Error::Format(
                            "--fit-card file is larger than 64 KiB".into(),
                        ));
                    }
                    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(p)?)?;
                    nexus_ollama::compile_nxm_v2::check_fit_card_shape(&v)?;
                    Some(v)
                }
                None => None,
            };
            // SECURITY: UNX-CON-13 enforces that the output ends with .nxm
            // (CWE-436). The check happens inside compile_gguf_to_nxm_v2.
            let parsed_policy = QuantPolicy::from_str(&policy)?;
            let opts = CompileOptions {
                policy: parsed_policy,
                group_size,
                verify_digest: false,
            };
            let cap = max_bytes.unwrap_or(nexus_ollama::DEFAULT_MAX_NXM_V2_BYTES);
            // The input kind comes from the file's magic bytes too, not only its name:
            // Ollama stores GGUF models as extension-less `sha256-...` blobs, which the
            // extension test sent to the safetensors parser (real run 2026-11-29).
            let is_gguf = source
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("gguf"))
                || (source.is_file() && {
                    let mut magic = [0u8; 4];
                    std::fs::File::open(&source)
                        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut magic))
                        .is_ok()
                        && &magic == b"GGUF"
                });
            let report = if is_gguf {
                nexus_ollama::compile_nxm_v2::compile_gguf_to_nxm_v2_with_card(
                    &source,
                    &output,
                    &opts,
                    cap,
                    card_json.as_ref(),
                )?
            } else {
                nexus_ollama::compile_nxm_v2::compile_safetensors_to_nxm_v2_with_card(
                    &source,
                    &output,
                    &opts,
                    cap,
                    card_json.as_ref(),
                )?
            };
            println!(
                "compiled {} -> {} ({} bytes)",
                source.display(),
                output.display(),
                report.file_size_bytes
            );
            println!("  file_sha256: {}", report.file_sha256);
            println!("  seg2_sha256: {}", report.seg2_sha256);
            println!(
                "  mean_cosine_similarity: {:.6}",
                report.mean_cosine_similarity
            );
            println!("  mean_mse: {:.8}", report.mean_mse);
            println!("  fidelity_entries: {}", report.fidelity_report.len());
            println!(
                "  file_size_bytes <= cap: {}",
                report.file_size_bytes <= cap
            );
            Ok(())
        }

        Commands::Synth { arch, output } => {
            let arch_norm = arch.trim().to_lowercase();
            let info = match arch_norm.as_str() {
                "transformer" => {
                    let is_gguf_file = output
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.eq_ignore_ascii_case("gguf"))
                        .unwrap_or(false);
                    if is_gguf_file {
                        let p = build_synthetic_transformer_gguf(&output)?;
                        serde_json::json!({
                            "arch": "transformer",
                            "kind": "gguf",
                            "path": p.display().to_string()
                        })
                    } else {
                        let entry = build_synthetic_ollama_store(&output)?;
                        serde_json::json!({
                            "arch": "transformer",
                            "kind": "ollama_store",
                            "path": output.display().to_string(),
                            "model_ref": entry.full_ref,
                            "model_digest": entry.model_digest
                        })
                    }
                }
                "moe" => {
                    let p = build_synthetic_moe_safetensors(&output)?;
                    serde_json::json!({
                        "arch": "moe",
                        "kind": "safetensors",
                        "path": p.display().to_string()
                    })
                }
                "mamba" => {
                    let p = build_synthetic_mamba_safetensors(&output)?;
                    serde_json::json!({
                        "arch": "mamba",
                        "kind": "safetensors",
                        "path": p.display().to_string()
                    })
                }
                "hybrid" => {
                    let p = build_synthetic_hybrid_safetensors(&output)?;
                    serde_json::json!({
                        "arch": "hybrid",
                        "kind": "safetensors",
                        "path": p.display().to_string()
                    })
                }
                other => {
                    return Err(nexus_ollama::Error::Format(format!(
                        "unknown synthetic architecture '{other}' (expected: transformer, moe, mamba, hybrid)"
                    )));
                }
            };
            println!("{}", serde_json::to_string_pretty(&info)?);
            Ok(())
        }

        Commands::SlicePlan {
            model,
            max_slice_mib,
            store,
            component,
            roots,
            out,
        } => {
            let set = open_big_model(&model, store.as_deref(), component.as_deref(), &roots)?;
            let plan =
                nexus_ollama::big_model::plan_slices(&set, max_slice_mib.saturating_mul(1 << 20))?;
            if let Some(o) = &out {
                write_new_json(o, &plan)?;
            }
            let experts = plan
                .slices
                .iter()
                .filter(|s| s.group.contains("experts["))
                .count();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "architecture": plan.architecture,
                    "shards": plan.shards,
                    "tensors": plan.tensors,
                    "layers": plan.layers,
                    "total_params": plan.total_params,
                    "total_tensor_bytes": plan.total_tensor_bytes,
                    "max_slice_bytes": plan.max_slice_bytes,
                    "slices": plan.slices.len(),
                    "expert_group_slices": experts,
                    "largest_slice_bytes": plan.slices.iter().map(|s| s.bytes).max(),
                    "plan_file": out.map(|o| o.display().to_string()),
                }))?
            );
            Ok(())
        }

        Commands::SliceRun {
            model,
            budget,
            auto_fraction,
            workers,
            sweeps,
            min_free_mib,
            spot_elements,
            max_slice_mib,
            limit_slices,
            pressure_wait_s,
            read_rate_mib,
            slowdown_cooldown,
            read_volume_warn_gib,
            hdd_single_reader,
            auto_throttle,
            throttle_high_pct,
            throttle_low_pct,
            resource_guard,
            min_free_ram_pct,
            resource_gpu,
            max_gpu_pct,
            drive_health,
            drive_hot_c,
            store,
            component,
            roots,
            out,
            metrics_out,
        } => {
            let set = open_big_model(&model, store.as_deref(), component.as_deref(), &roots)?;
            // Drive safeguards (DRV-1..4): off unless a flag asks; values are range-checked by the guard.
            let storage_cfg = nexus_ollama::storage_guard::StorageGuardConfig {
                read_rate_cap: read_rate_mib.map(|m| m.saturating_mul(1 << 20)),
                slowdown_cooldown,
                read_volume_warn: read_volume_warn_gib.map(|g| g.saturating_mul(1 << 30)),
                hdd_single_reader,
                auto_throttle: throttle_cfg(auto_throttle, throttle_high_pct, throttle_low_pct),
                resource: resource_cfg(resource_guard, min_free_ram_pct, resource_gpu, max_gpu_pct),
                drive_health: nexus_ollama::drive_health::DriveHealthConfig {
                    enabled: drive_health,
                    hot_c: drive_hot_c.unwrap_or(0),
                    pause_ms: 0,
                },
                ..Default::default()
            };
            let guard = if storage_cfg.any_on() {
                let kind = nexus_ollama::storage_guard::drive_kind(&model);
                Some(std::sync::Arc::new(
                    nexus_ollama::storage_guard::StorageGuard::new(storage_cfg, kind)?
                        .watch_drive(&model),
                ))
            } else {
                None
            };
            let budget = if budget.eq_ignore_ascii_case("auto") {
                nexus_ollama::big_model::BudgetMode::Auto {
                    fraction: auto_fraction,
                    cap: None,
                }
            } else {
                let mib: u64 = budget.parse().map_err(|_| {
                    nexus_ollama::Error::Format("--budget must be `auto` or a MiB count".into())
                })?;
                nexus_ollama::big_model::BudgetMode::Fixed(mib.saturating_mul(1 << 20))
            };
            let rep = nexus_ollama::big_model::run_slices(
                &set,
                &nexus_ollama::big_model::RunOptions {
                    budget,
                    workers,
                    sweeps,
                    min_free_bytes: min_free_mib.saturating_mul(1 << 20),
                    spot_elements: if spot_elements == 0 {
                        None
                    } else {
                        Some(spot_elements)
                    },
                    max_slice_bytes: max_slice_mib.map(|m| m.saturating_mul(1 << 20)),
                    limit_slices,
                    pressure_wait: std::time::Duration::from_secs(pressure_wait_s.min(3600)),
                    control: Default::default(),
                    storage: guard,
                },
            )?;
            if let Some(o) = &out {
                write_new_json(o, &rep)?;
            }
            if let Some(p) = &metrics_out {
                nexus_ollama::bench_metrics::from_slice_run(&rep).write_new(p)?;
            }
            let mut summary = serde_json::to_value(&rep)?;
            if let Some(obj) = summary.as_object_mut() {
                obj.remove("slices");
                obj.insert(
                    "report_file".into(),
                    serde_json::json!(out.map(|o| o.display().to_string())),
                );
            }
            println!("{}", serde_json::to_string_pretty(&summary)?);
            // A run that broke its budget, lost coverage, decoded non-finite weights
            // or read different bytes in two sweeps exits non-zero (CWE-754).
            let ok = rep.budget_never_exceeded
                && rep.determinism_mismatched == 0
                && rep
                    .sweeps
                    .iter()
                    .all(|s| s.full_coverage && s.non_finite_slices == 0);
            if !ok {
                return Err(nexus_ollama::Error::Format(
                    "slice run failed a check: see the report".into(),
                ));
            }
            Ok(())
        }

        Commands::SliceFuse {
            a,
            b,
            out_dir,
            method,
            t,
            out_type,
            workers,
            chunk_elements,
            limit_tensors,
            resume,
            report,
            min_free_gib,
            write_slowdown_pause,
            auto_throttle,
            throttle_high_pct,
            throttle_low_pct,
            resource_guard,
            min_free_ram_pct,
            resource_gpu,
            max_gpu_pct,
        } => {
            let method = match method.as_str() {
                "linear" => nexus_ollama::big_model::FuseMethod::Linear { t },
                "slerp" => nexus_ollama::big_model::FuseMethod::Slerp { t },
                other => {
                    return Err(nexus_ollama::Error::Unsupported(format!(
                        "fuse method '{other}' (use linear or slerp)"
                    )))
                }
            };
            let out_type = nexus_ollama::quant::GgmlType::from_name(&out_type.to_ascii_uppercase())
                .ok_or_else(|| nexus_ollama::Error::Format("unknown --out-type".into()))?;
            // DRV-7 write safeguards: on only when a flag asks for them.
            let write_cfg = nexus_ollama::write_guard::WriteGuardConfig {
                min_free_bytes: min_free_gib.map(|g| g.saturating_mul(1 << 30)),
                slowdown_pause: write_slowdown_pause,
                cooldown_ms: 0,
                auto_throttle: throttle_cfg(auto_throttle, throttle_high_pct, throttle_low_pct),
                resource: resource_cfg(resource_guard, min_free_ram_pct, resource_gpu, max_gpu_pct),
            };
            let write_guard = if write_cfg.min_free_bytes.is_some()
                || write_cfg.slowdown_pause
                || write_cfg.auto_throttle.enabled
                || write_cfg.resource.enabled
                || write_cfg.resource.gpu
            {
                Some(std::sync::Arc::new(
                    nexus_ollama::write_guard::WriteGuard::new(write_cfg)?,
                ))
            } else {
                None
            };
            let sa = nexus_ollama::big_model::ShardSet::open(&a)?;
            let sb = nexus_ollama::big_model::ShardSet::open(&b)?;
            let rep = nexus_ollama::big_model::fuse_shard_sets(
                &sa,
                &sb,
                &out_dir,
                &nexus_ollama::big_model::FuseOptions {
                    method,
                    out_type,
                    workers,
                    chunk_elements,
                    limit_tensors,
                    resume,
                    control: Default::default(),
                    write_guard,
                },
            )?;
            if let Some(o) = &report {
                write_new_json(o, &rep)?;
            }
            let mut summary = serde_json::to_value(&rep)?;
            if let Some(obj) = summary.as_object_mut() {
                obj.remove("per_tensor");
            }
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }

        Commands::CompositeVerify {
            path,
            verify_linked,
            store,
            roots,
        } => {
            // SECURITY: the anti-rollback ledger lives in the store; verifying against a
            // different store than the one the mutations wrote to skips the check
            // (CWE-345; found by real-run RR-W3-207).
            let store_root = store.unwrap_or_else(|| {
                path.parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("."))
            });
            let store = open_store_with_roots(&store_root, &roots)?;
            let opts = nexus_ollama::composite_v21::VerifyOptions {
                verify_all_blobs: verify_linked,
                ..Default::default()
            };
            let report = nexus_ollama::composite_v21::verify_composite(&path, &store, &opts)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            // SECURITY: a verifier that reports `valid: false` must exit non-zero, or a
            // script/CI step that trusts the exit code accepts a tampered container
            // (CWE-754, CWE-345; found by real-run RR-W3-070).
            if !report.valid {
                return Err(nexus_ollama::Error::Format(
                    "composite verification failed: see `valid` in the report".to_string(),
                ));
            }
            Ok(())
        }

        Commands::CompositeCreate {
            output,
            uuid,
            components,
            store,
            key_hex,
            roots,
        } => {
            let store = open_store_with_roots(&store, &roots)?;
            let inputs: Vec<nexus_ollama::composite_v21::ComponentAddInput> =
                serde_json::from_slice(&std::fs::read(&components)?)?;
            let key = parse_signing_key(key_hex.as_deref())?;
            let key_ref = key.as_ref().map(|k| (k, "cli-owner"));
            let opened = nexus_ollama::composite_v21::create_composite(
                &output,
                &uuid,
                inputs,
                vec![],
                vec![],
                serde_json::json!({ "schema_version": 1 }),
                &store,
                key_ref,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "created": output.display().to_string(),
                    "file_uuid": opened.directory.profile.file_uuid,
                    "generation": opened.locator.generation,
                    "active_slot": opened.active_slot,
                    "components": opened.directory.identity.components.len(),
                }))?
            );
            Ok(())
        }

        Commands::CompositeAdd {
            path,
            component,
            store,
            key_hex,
            roots,
        } => {
            let store = open_store_with_roots(&store, &roots)?;
            let input: nexus_ollama::composite_v21::ComponentAddInput =
                serde_json::from_slice(&std::fs::read(&component)?)?;
            let key = parse_signing_key(key_hex.as_deref())?;
            let key_ref = key.as_ref().map(|k| (k, "cli-owner"));
            let opened =
                nexus_ollama::composite_v21::add_component(&path, input, None, &store, key_ref)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "path": path.display().to_string(),
                    "generation": opened.locator.generation,
                    "active_slot": opened.active_slot,
                    "components": opened.directory.identity.components.len(),
                }))?
            );
            Ok(())
        }

        Commands::CompositeRemove {
            path,
            component_id,
            store,
            key_hex,
        } => {
            let store = nexus_ollama::composite_v21::ComponentStore::open(&store)?;
            let key = parse_signing_key(key_hex.as_deref())?;
            let key_ref = key.as_ref().map(|k| (k, "cli-owner"));
            let opened = nexus_ollama::composite_v21::remove_component(
                &path,
                &component_id,
                None,
                &store,
                key_ref,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "path": path.display().to_string(),
                    "generation": opened.locator.generation,
                    "components": opened.directory.identity.components.len(),
                }))?
            );
            Ok(())
        }

        Commands::CompositeReplace {
            path,
            component_id,
            replacement,
            store,
            key_hex,
        } => {
            let store = nexus_ollama::composite_v21::ComponentStore::open(&store)?;
            let input: nexus_ollama::composite_v21::ComponentAddInput =
                serde_json::from_slice(&std::fs::read(&replacement)?)?;
            let key = parse_signing_key(key_hex.as_deref())?;
            let key_ref = key.as_ref().map(|k| (k, "cli-owner"));
            let opened = nexus_ollama::composite_v21::replace_component(
                &path,
                &component_id,
                input,
                None,
                &store,
                key_ref,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "path": path.display().to_string(),
                    "generation": opened.locator.generation,
                    "components": opened.directory.identity.components.len(),
                }))?
            );
            Ok(())
        }

        Commands::CompositeRollback {
            path,
            store,
            key_hex,
        } => {
            let store = nexus_ollama::composite_v21::ComponentStore::open(&store)?;
            let key = parse_signing_key(key_hex.as_deref())?;
            let key_ref = key.as_ref().map(|k| (k, "cli-owner"));
            let opened = nexus_ollama::composite_v21::rollback_composite(&path, &store, key_ref)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "path": path.display().to_string(),
                    "generation": opened.locator.generation,
                    "components": opened.directory.identity.components.len(),
                }))?
            );
            Ok(())
        }

        Commands::CompositeCompact { path, store } => {
            let store = nexus_ollama::composite_v21::ComponentStore::open(&store)?;
            let opened = nexus_ollama::composite_v21::compact_composite(&path, &store)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "path": path.display().to_string(),
                    "generation": opened.locator.generation,
                    "components": opened.directory.identity.components.len(),
                }))?
            );
            Ok(())
        }

        Commands::CompositeUnpack {
            path,
            output_dir,
            store,
        } => {
            let store = nexus_ollama::composite_v21::ComponentStore::open(&store)?;
            let report = nexus_ollama::composite_v21::unpack_composite(&path, &output_dir, &store)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }

        Commands::CompositePipelinesExport { path, output } => {
            let export = nexus_ollama::composite_v21::export_pipelines(&path)?;
            std::fs::write(&output, serde_json::to_vec_pretty(&export)?)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "exported": output.display().to_string(),
                    "source_file_uuid": export.file_uuid,
                    "source_generation": export.generation,
                    "pipelines": export.pipelines.len(),
                    "bindings": export.bindings.len(),
                }))?
            );
            Ok(())
        }

        Commands::CompositePipelinesImport {
            path,
            export,
            store,
            key_hex,
        } => {
            let store = nexus_ollama::composite_v21::ComponentStore::open(&store)?;
            let export: nexus_ollama::composite_v21::PipelineExport =
                serde_json::from_slice(&std::fs::read(&export)?)?;
            let key = parse_signing_key(key_hex.as_deref())?;
            let key_ref = key.as_ref().map(|k| (k, "cli-owner"));
            let opened =
                nexus_ollama::composite_v21::import_pipelines(&path, &export, &store, key_ref)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "path": path.display().to_string(),
                    "generation": opened.locator.generation,
                    "pipelines": opened.directory.identity.pipelines.len(),
                    "bindings": opened.directory.identity.bindings.len(),
                }))?
            );
            Ok(())
        }

        Commands::CompositeCheckLinks { path, store } => {
            let store = nexus_ollama::composite_v21::ComponentStore::open(&store)?;
            let statuses = nexus_ollama::composite_v21::check_linked_components(&path, &store)?;
            println!("{}", serde_json::to_string_pretty(&statuses)?);
            Ok(())
        }

        Commands::CompositeImportFolder {
            folder,
            output,
            uuid,
            store,
            key_hex,
        } => {
            let store = nexus_ollama::composite_v21::ComponentStore::open(&store)?;
            let key = parse_signing_key(key_hex.as_deref())?;
            let key_ref = key.as_ref().map(|k| (k, "cli-owner"));
            let (_opened, report) = nexus_ollama::composite_v21::import_folder_as_composite(
                &folder,
                &output,
                &uuid,
                serde_json::json!({}),
                &store,
                key_ref,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }

        Commands::CompositeIntegrityState { path, store } => {
            let store = nexus_ollama::composite_v21::ComponentStore::open(&store)?;
            let st = nexus_ollama::composite_v21::file_integrity_state(&path, &store)?;
            println!("{}", serde_json::to_string_pretty(&st)?);
            Ok(())
        }

        Commands::CompositeParityEnable {
            path,
            blob_sha256,
            store,
        } => {
            let store = nexus_ollama::composite_v21::ComponentStore::open(&store)?;
            let opened =
                nexus_ollama::composite_v21::enable_blob_parity(&path, &blob_sha256, &store)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&opened.directory.ledger.entries.last().unwrap())?
            );
            Ok(())
        }

        Commands::CompositeParityCheck {
            path,
            blob_sha256,
            store,
        } => {
            let store = nexus_ollama::composite_v21::ComponentStore::open(&store)?;
            let report =
                nexus_ollama::composite_v21::check_blob_parity(&path, &blob_sha256, &store)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }

        Commands::CompositeParityRepair {
            path,
            blob_sha256,
            store,
        } => {
            let store = nexus_ollama::composite_v21::ComponentStore::open(&store)?;
            let report =
                nexus_ollama::composite_v21::repair_blob_from_parity(&path, &blob_sha256, &store)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }

        Commands::CompositeAddV1Passthrough {
            path,
            v1_file,
            component_id,
            store,
            key_hex,
        } => {
            let store = nexus_ollama::composite_v21::ComponentStore::open(&store)?;
            let key = parse_signing_key(key_hex.as_deref())?;
            let key_ref = key.as_ref().map(|k| (k, "cli-owner"));
            let opened = nexus_ollama::composite_v21::add_v1_passthrough(
                &path,
                &v1_file,
                &component_id,
                &store,
                key_ref,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&opened.directory.ledger.entries.last().unwrap())?
            );
            Ok(())
        }

        Commands::CompositeView { path, view } => {
            let spec: nexus_ollama::composite_v21::ViewSpec = serde_json::from_str(&view)
                .map_err(|e| nexus_ollama::Error::Format(format!("invalid view JSON: {e}")))?;
            let report = nexus_ollama::composite_v21::derive_blob_views(&path, &spec)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }

        Commands::CompositeEncodingRegistry => {
            let reg = nexus_ollama::ggml_ternary_bridge::encoding_registry();
            println!("{}", serde_json::to_string_pretty(&reg)?);
            Ok(())
        }

        Commands::CompositePassthrough { path } => {
            let report = nexus_ollama::composite_v21::container_passthrough_report(&path)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }

        Commands::CompositeDownloadBegin {
            sha256,
            byte_len,
            store,
        } => {
            let store = nexus_ollama::composite_v21::ComponentStore::open(&store)?;
            let session = store.begin_download(&sha256, byte_len)?;
            let resumed = session.bytes_written > 0;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "sha256": session.expected_sha256,
                    "bytes_written": session.bytes_written,
                    "resumed": resumed,
                }))?
            );
            Ok(())
        }

        Commands::CompositeDownloadAppend {
            sha256,
            chunk_file,
            byte_len,
            store,
        } => {
            let store = nexus_ollama::composite_v21::ComponentStore::open(&store)?;
            let mut session = store.begin_download(&sha256, byte_len)?;
            let chunk = std::fs::read(&chunk_file)?;
            let written = store.append_download_chunk(&mut session, &chunk)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "sha256": session.expected_sha256,
                    "bytes_written": written,
                    "expected_len": session.expected_len,
                }))?
            );
            Ok(())
        }

        Commands::CompositeDownloadFinish {
            sha256,
            byte_len,
            store,
        } => {
            let store = nexus_ollama::composite_v21::ComponentStore::open(&store)?;
            let mut session = store.begin_download(&sha256, byte_len)?;
            let report = store.finish_download(&mut session)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }

        Commands::CompositeDownloadAbort {
            sha256,
            byte_len,
            store,
        } => {
            let store = nexus_ollama::composite_v21::ComponentStore::open(&store)?;
            let session = store.begin_download(&sha256, byte_len)?;
            store.abort_download(&session)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "sha256": sha256,
                    "aborted": true,
                }))?
            );
            Ok(())
        }

        Commands::CompositeImportOllama {
            store_root,
            model_ref,
            output,
            uuid,
            store,
            key_hex,
        } => {
            let store = nexus_ollama::composite_v21::ComponentStore::open(&store)?;
            let key = parse_signing_key(key_hex.as_deref())?;
            let key_ref = key.as_ref().map(|k| (k, "cli-owner"));
            let (_opened, report) = nexus_ollama::composite_v21::import_ollama_model_as_composite(
                &store_root,
                &model_ref,
                &output,
                &uuid,
                serde_json::json!({}),
                &store,
                key_ref,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
    }
}

/// Opens a component store and registers each `alias=DIR` approved root.
///
/// Security: aliases are validated and directories canonicalised by
/// `register_approved_root`; linked paths can then resolve only inside them
/// (`UNX-SEC-02`, `CWE-22`). Without a root, linked components are refused,
/// which is why the CLI could not create or verify a linked composite before.
fn open_store_with_roots(
    store_root: &Path,
    roots: &[String],
) -> nexus_ollama::Result<nexus_ollama::composite_v21::ComponentStore> {
    let mut store = nexus_ollama::composite_v21::ComponentStore::open(store_root)?;
    for r in roots {
        let (alias, dir) = r.split_once('=').ok_or_else(|| {
            nexus_ollama::Error::Format(format!("--root '{r}' must be ALIAS=DIR"))
        })?;
        store.register_approved_root(alias.trim(), dir.trim())?;
    }
    Ok(store)
}

/// Opens a big model from a GGUF path (single or split) or a `.nxm` composite.
fn open_big_model(
    model: &Path,
    store: Option<&Path>,
    component: Option<&str>,
    roots: &[String],
) -> nexus_ollama::Result<nexus_ollama::big_model::ShardSet> {
    let is_nxm = model
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("nxm"));
    if is_nxm {
        let root = store
            .map(Path::to_path_buf)
            .or_else(|| model.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("."));
        let st = open_store_with_roots(&root, roots)?;
        nexus_ollama::big_model::ShardSet::open_from_composite(model, &st, component)
    } else {
        nexus_ollama::big_model::ShardSet::open(model)
    }
}

/// Builds the DRV-13 automatic-throttle settings from the CLI flags (`0` means "use the default"); the values
/// are range-checked by `AutoThrottleConfig::validate` when the guard is built (CWE-20).
fn throttle_cfg(
    on: bool,
    high: Option<u8>,
    low: Option<u8>,
) -> nexus_ollama::auto_throttle::AutoThrottleConfig {
    nexus_ollama::auto_throttle::AutoThrottleConfig {
        enabled: on,
        high_pct: high.unwrap_or(0),
        low_pct: low.unwrap_or(0),
        ..Default::default()
    }
}

/// Builds the DRV-14 resource-guard settings from the CLI flags (`None` = default floor); range-checked by
/// `ResourceGuardConfig::validate` when the guard is built (CWE-20).
fn resource_cfg(
    on: bool,
    min_free_ram_pct: Option<u8>,
    gpu: bool,
    max_gpu_pct: Option<u8>,
) -> nexus_ollama::resource_monitor::ResourceGuardConfig {
    // Range checks (CWE-20) happen in ResourceGuardConfig::validate when the guard is built.
    nexus_ollama::resource_monitor::ResourceGuardConfig {
        enabled: on,
        min_free_ram_pct: min_free_ram_pct.unwrap_or(0),
        gpu,
        max_gpu_pct: max_gpu_pct.unwrap_or(0),
        ..Default::default()
    }
}

/// Writes JSON to a new file; refuses to overwrite an existing one (`CWE-73`).
fn write_new_json<T: serde::Serialize>(path: &Path, value: &T) -> nexus_ollama::Result<()> {
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    serde_json::to_writer_pretty(std::io::BufWriter::new(f), value)?;
    Ok(())
}

/// Parses the optional CLI signing key: 64 hex characters -> 32 bytes
/// (`UNX-SEC-04`). Private keys are read from the argument, never stored.
fn parse_signing_key(key_hex: Option<&str>) -> nexus_ollama::Result<Option<[u8; 32]>> {
    let Some(text) = key_hex else {
        return Ok(None);
    };
    let bytes = hex::decode(text.trim())
        .map_err(|_| nexus_ollama::Error::Format("key_hex must be 64 hex characters".into()))?;
    if bytes.len() != 32 {
        return Err(nexus_ollama::Error::Format(
            "key_hex must decode to exactly 32 bytes".into(),
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(Some(key))
}

/// Opens any model the engine runs as a [`nexus_ollama::NexusFile`]: a NEXUS container (by magic: `.nexus`,
/// compiled `.nxm`, `.dbrt`), a GGUF / safetensors source (direct load, `policy` for tensors that need
/// transcoding), or `ollama:<name:tag>`.
///
/// # Security
/// Containers are opened by content through the unified loader (CWE-436); weights of `.nexus` / `.nxm` / `.dbrt`
/// inputs are verified against their recorded digests before they are copied (CWE-345, NIST SI-7).
fn open_any_model(
    source: &str,
    models_dir_override: Option<&Path>,
    policy: QuantPolicy,
) -> nexus_ollama::Result<nexus_ollama::NexusFile> {
    let opts = nexus_ollama::DirectLoadOptions {
        transcode: policy,
        ..Default::default()
    };
    if let Some(tag) = source.strip_prefix("ollama:") {
        let dir = discover_models_dir(models_dir_override)
            .ok_or_else(|| nexus_ollama::Error::NotFound("no Ollama models folder found".into()))?;
        return nexus_ollama::open_ollama_direct(&dir, tag, &opts);
    }
    let p = Path::new(source);
    if p.is_file() && sniff_container_file(p).is_ok() {
        let file = match UniversalContainer::open(p)? {
            UniversalContainer::NexusV1 { file, .. } => file,
            UniversalContainer::NxmV2(nxm) => nxm.embedded_nexus.ok_or_else(|| {
                nexus_ollama::Error::Unsupported("this .nxm file has no compiled weights".into())
            })?,
            UniversalContainer::Dbrt(m) => {
                m.verify_tensors()?;
                return Ok(m.into_file());
            }
            UniversalContainer::SafetensorsNx { .. } => {
                return Err(nexus_ollama::Error::Unsupported(
                    "compile SafeTensors-NX shards first".into(),
                ))
            }
        };
        if let nexus_ollama::PayloadVerification::NotRecorded = file.verify_payload_digest()? {
            eprintln!(
                "warning: the source records no payload digest; its weights were not verified"
            );
        }
        return Ok(file);
    }
    nexus_ollama::open_direct(p, &opts)
}

fn inspect_source(
    source: &str,
    models_dir_override: Option<&Path>,
) -> nexus_ollama::Result<serde_json::Value> {
    let p = Path::new(source);
    if p.is_file() {
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        // `.nexus` v1 and `.nxm` v2 go through the unified single-handle loader (`UNX-FMT-02`, `UNX-CON-13`):
        // the kind comes from the magic, a name that disagrees with the content is refused (`CWE-436`),
        // and `.nxm` metadata reads are bounded (`16 MiB` cap) without reading multi-GB weight segments onto the heap.
        let claims_container = ContainerKind::claimed_by_extension(p).is_some();
        if claims_container || sniff_container_file(p).is_ok() {
            match UniversalContainer::open(p)? {
                UniversalContainer::NexusV1 {
                    file: nf,
                    file_size_bytes,
                    ..
                } => {
                    return Ok(serde_json::json!({
                        "kind": "nexus",
                        "file_size_bytes": file_size_bytes,
                        "header": {
                            "alignment": nf.header().alignment,
                            "flags": nf.header().flags,
                            "manifest_len": nf.header().manifest_len,
                            "payload_offset": nf.header().payload_offset,
                            "payload_len": nf.header().payload_len,
                            "manifest_sha256": hex::encode(nf.header().manifest_sha256),
                        },
                        "manifest": nf.manifest(),
                    }));
                }
                UniversalContainer::NxmV2(nxm) => {
                    let superblock: serde_json::Value =
                        serde_json::from_str(&nxm.seg0_superblock_json)
                            .unwrap_or(serde_json::Value::Null);
                    let execution_dag: serde_json::Value =
                        serde_json::from_str(&nxm.seg1_execution_dag_json)
                            .unwrap_or(serde_json::Value::Null);
                    let composite_v21 =
                        nexus_ollama::composite_v21::open_composite(p)
                            .ok()
                            .map(|c| {
                                serde_json::json!({
                                    "schema_version": c.directory.profile.version,
                                    "file_uuid": c.directory.profile.file_uuid,
                                    "generation": c.locator.generation,
                                    "active_slot": c.active_slot,
                                    "components": c.directory.identity.components.len(),
                                    "locations": c.directory.location.blob_locations.len(),
                                })
                            });
                    return Ok(serde_json::json!({
                        "kind": "nxm",
                        "format": if composite_v21.is_some() { "nxm-v2.1" } else { "nxm-v2" },
                        "file_size_bytes": nxm.file_size_bytes,
                        "encrypted_segments_mask": nxm.encrypted_segments_mask,
                        "warnings": nexus_ollama::container::nxm_v2_mask_warnings_for_mask(
                            nxm.encrypted_segments_mask,
                        ),
                        "global_merkle_root": hex::encode(nxm.global_merkle_root),
                        "has_executable_weights": nxm.embedded_nexus.is_some(),
                        "composite_v21": composite_v21,
                        "superblock": superblock,
                        "execution_dag": execution_dag,
                        "segments_bytes": [
                            nxm.segment_extents[0].1,
                            nxm.segment_extents[1].1,
                            nxm.segment_extents[2].1,
                            nxm.segment_extents[3].1,
                            nxm.segment_extents[4].1,
                            nxm.segment_extents[5].1,
                            nxm.segment_extents[6].1,
                            nxm.segment_extents[7].1,
                        ],
                        "manifest": nxm.embedded_nexus.as_ref().map(|nf| nf.manifest()),
                    }));
                }
                UniversalContainer::Dbrt(m) => {
                    return Ok(serde_json::json!({
                        "kind": "dbrt",
                        "format": m.header().format,
                        "file_size_bytes": m.file_size(),
                        "header_len": m.header().header_len,
                        "extents": m.header().tensors.len(),
                        "meta": m.header().meta,
                        "manifest": m.file().manifest(),
                    }));
                }
                UniversalContainer::SafetensorsNx {
                    file_size_bytes,
                    header_json_len,
                    model: st,
                    ..
                } => {
                    return Ok(serde_json::json!({
                        "kind": "safetensors-nx",
                        "total_file_bytes": file_size_bytes,
                        "header_json_len": header_json_len,
                        "tensor_count": st.tensors.len(),
                        "tensors": st.tensors,
                    }));
                }
            }
        }
        if ext.eq_ignore_ascii_case("gguf") {
            let gguf = GgufFile::open(p)?;
            let (arch, layers) = classify_gguf(&gguf)?;
            return Ok(serde_json::json!({
                "kind": "gguf",
                "version": gguf.version,
                "alignment": gguf.alignment,
                "file_size_bytes": gguf.file_size,
                "architecture": arch,
                "layer_count": layers.len(),
                "tensor_count": gguf.tensors.len(),
                "tensors": gguf.tensors,
            }));
        }
        let st = SafetensorsModel::open(p)?;
        let (arch, layers) = classify_safetensors(&st)?;
        return Ok(serde_json::json!({
            "kind": "safetensors",
            "total_file_bytes": st.total_file_bytes,
            "architecture": arch,
            "layer_count": layers.len(),
            "tensor_count": st.tensors.len(),
            "tensors": st.tensors,
        }));
    }

    if p.is_dir() {
        if p.join("manifests").is_dir() && p.join("blobs").is_dir() {
            let models = list_ollama_models(p)?;
            return Ok(serde_json::json!({
                "kind": "ollama_store",
                "models_dir": p.display().to_string(),
                "models": models,
            }));
        }
        let st = SafetensorsModel::open(p)?;
        let (arch, layers) = classify_safetensors(&st)?;
        return Ok(serde_json::json!({
            "kind": "safetensors",
            "total_file_bytes": st.total_file_bytes,
            "architecture": arch,
            "layer_count": layers.len(),
            "tensor_count": st.tensors.len(),
            "tensors": st.tensors,
        }));
    }

    // Ollama model reference
    let dir = discover_models_dir(models_dir_override).ok_or_else(|| {
        nexus_ollama::Error::NotFound(format!(
            "source '{source}' not found and no Ollama models directory detected"
        ))
    })?;
    let entry = resolve_ollama_model(&dir, source)?;
    let gguf = GgufFile::open(&entry.model_blob_path)?;
    let (arch, layers) = classify_gguf(&gguf)?;
    Ok(serde_json::json!({
        "kind": "ollama_model",
        "ollama": entry,
        "architecture": arch,
        "layer_count": layers.len(),
        "tensor_count": gguf.tensors.len(),
        // Bound the diagnostic listing for unusually large or hostile models.
        // It contains source shapes and role mappings, never tensor weights.
        "layers": layers.iter().take(10_000).collect::<Vec<_>>(),
        "layer_listing_truncated": layers.len() > 10_000,
        "tensors": gguf.tensors.iter().take(10_000).collect::<Vec<_>>(),
        "tensor_listing_truncated": gguf.tensors.len() > 10_000,
    }))
}

/// DIAG-2/3: runs `command` (no shell) while following the CPU package energy counter; returns the child's failure
/// as an error so scripts notice it.
///
/// Security: the command is the caller's own (this is a local CLI, same rights as the caller; no shell, so no
/// metacharacter injection, CWE-78); the report file is created new, never overwritten (CWE-73); no extra rights
/// are requested (CWE-250).
fn energy_measure(
    out: Option<PathBuf>,
    tokens: Option<u64>,
    interval_ms: u64,
    command: &[String],
) -> nexus_ollama::Result<()> {
    use nexus_ollama::energy;
    if !(100..=60_000).contains(&interval_ms) {
        return Err(nexus_ollama::Error::Format(
            "--interval-ms must be 100 to 60000".into(),
        ));
    }
    let Some((prog, args)) = command.split_first() else {
        return Err(nexus_ollama::Error::Format(
            "give the command to measure after --".into(),
        ));
    };
    // SECURITY: create the report file before the run so a clash is found early and nothing is overwritten.
    let mut out_file = match &out {
        Some(p) => Some(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(p)?,
        ),
        None => None,
    };
    let meter = energy::EnergyMeter::start();
    let started = std::time::Instant::now();
    let mut child = std::process::Command::new(prog).args(args).spawn()?;
    let (status, report) = match meter {
        Ok(mut m) => {
            // Poll the child often (quick exit), read the counter every `interval_ms` (before it can wrap).
            let interval = std::time::Duration::from_millis(interval_ms);
            let mut last = std::time::Instant::now();
            let status = loop {
                if let Some(s) = child.try_wait()? {
                    break s;
                }
                std::thread::sleep(interval.min(std::time::Duration::from_millis(100)));
                if last.elapsed() >= interval {
                    m.sample();
                    last = std::time::Instant::now();
                }
            };
            (status, m.finish())
        }
        Err(why) => {
            let status = child.wait()?;
            (
                status,
                energy::unavailable(why, started.elapsed().as_secs_f64()),
            )
        }
    };
    let mut v = serde_json::to_value(&report)?;
    if let Some(o) = v.as_object_mut() {
        o.insert("schema".into(), serde_json::json!(1));
        o.insert("exit_code".into(), serde_json::json!(status.code()));
        if let Some(t) = tokens {
            o.insert("tokens".into(), serde_json::json!(t));
            if let Some(jpt) = energy::joules_per_token(&report, t) {
                o.insert("joules_per_token".into(), serde_json::json!(jpt));
            }
        }
    }
    let text = serde_json::to_string_pretty(&v)?;
    eprintln!("{text}");
    if let Some(f) = out_file.as_mut() {
        use std::io::Write;
        f.write_all(text.as_bytes())?;
        f.write_all(b"\n")?;
    }
    if status.success() {
        Ok(())
    } else {
        Err(nexus_ollama::Error::Format(format!(
            "the measured command failed ({status})"
        )))
    }
}

/// DRV-10: checks `files` against the ledger and prints one JSON line per file.
///
/// Security: read-only on the model files (CWE-732: nothing is changed); the ledger is written atomically; the
/// output shows the paths the person gave and hashes only.
fn integrity_check(
    ledger_path: &Path,
    max_age_days: u64,
    files: &[PathBuf],
) -> nexus_ollama::Result<()> {
    use nexus_ollama::integrity_watch::Ledger;
    if max_age_days > 3650 {
        return Err(nexus_ollama::Error::Format(
            "--max-age-days must be 0 to 3650".into(),
        ));
    }
    let mut ledger = Ledger::load(ledger_path).map_err(nexus_ollama::Error::Format)?;
    let mut problems = 0usize;
    for f in files {
        let out = ledger
            .check_file(f, max_age_days.saturating_mul(86_400), None)
            .map_err(nexus_ollama::Error::Format)?;
        problems += usize::from(out.is_problem());
        println!(
            "{}",
            serde_json::json!({ "file": f.display().to_string(), "outcome": out })
        );
    }
    ledger
        .save(ledger_path)
        .map_err(nexus_ollama::Error::Format)?;
    if problems == 0 {
        Ok(())
    } else {
        Err(nexus_ollama::Error::Format(format!(
            "{problems} file(s) need attention: see the lines above"
        )))
    }
}
