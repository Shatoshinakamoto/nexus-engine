// =============================================================================
// @security NIST SP 800-53 SI-7 / SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-354, CWE-400, CWE-502.
// File: crates/nexus-runtime/src/adapter_bind.rs
// Purpose: Fits a shared LoRA adapter to one model file on this computer (community hub plan row CSH-48).
//          Shared adapters come in three formats: a NEXUS update (`.nxu`), Hugging Face PEFT
//          (`adapter_model.safetensors` + `adapter_config.json`) and a llama.cpp GGUF adapter. Each names the layers
//          of the model it was trained on. This module maps those names to the layers of the chosen model, checks
//          every size, puts rows in the order this model file uses, and returns plain LoRA factors. The caller signs
//          them as a `.nxu` update for exactly that file (`nxu`, `adapter_generations`).
// Inputs:  the adapter's bytes or a private, hash-checked copy of its file; its config; the opened model.
// Outputs: LoRA factors with this model's layer names, or a refusal with a fixed code.
// Trust boundary: everything in an adapter is UNTRUSTED: a stranger made it. The caller has already checked that the
//          bytes are the ones the publisher signed; that says who made the file, not that it is right.
// Security controls:
//   - CWE-502: data only. safetensors, GGUF and JSON are read by the crate's bounds-checked readers; nothing in an
//     adapter is run, and no name in it is ever used as a path or a command.
//   - CWE-20 / CWE-754 / NIST SI-10: all or nothing. One layer that cannot be mapped, one size that differs or one
//     training option this module does not fully understand refuses the whole adapter: applying a part of it, or
//     applying it wrongly, would change the model in a way nobody trained.
//   - CWE-184: only layers on the update allow-list (`nxu::is_allowed_target`: attention and MLP projections).
//   - CWE-400 / CWE-770: rank, layer count and output size are bounded before any number is read.
//   - CWE-209 / CWE-117: errors are fixed codes; a detail is a layer or option name reduced to plain characters.
//   - The result goes through the full `.nxu` verifier again before it is stored and at every load (values, sizes,
//     strength), so a mistake here is still caught there.
// Dependencies: `nexus-ollama` (GGUF and `.nexus` readers, layer names), `serde_json` (config), crate modules only.
// =============================================================================

//! Fits a shared LoRA adapter to a model file: names, sizes, row order, strength.

use std::collections::BTreeMap;
use std::path::Path;

use nexus_ollama::arch::ArchitectureConfig;
use nexus_ollama::{canonicalize_tensor_name, GgmlType, GgufFile, NexusFile};
use serde_json::Value;

use crate::native_io::{encode, Dt, StSource};
use crate::nxu::{self, AdapterTensor, ParsedUpdate, VerifyPolicy};

/// Largest `adapter_config.json` read (bytes). Real ones are about 1 KB.
pub const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
/// Numbers are kept in full 32-bit precision up to this many bytes; a larger adapter is stored in half precision.
const FULL_PRECISION_BYTES: u64 = 256 * 1024 * 1024;
/// Room kept for the signed header of the update made from the result.
const HEADER_ROOM: u64 = nxu::MAX_HEADER_BYTES + 64;

/// A shared adapter in one of the three formats the hub knows.
///
/// The paths must be private copies whose hash was checked while they were written: the readers map the file into
/// memory, so it must not change while it is read (CWE-367).
pub enum Adapter<'a> {
    /// A NEXUS update file (`.nxu`): its bytes.
    Nxu(&'a [u8]),
    /// A PEFT adapter: `adapter_model.safetensors` and the bytes of its `adapter_config.json`.
    Peft { weights: &'a Path, config: &'a [u8] },
    /// A llama.cpp LoRA adapter (GGUF with `general.type = adapter`).
    Gguf(&'a Path),
}

/// Upper bounds of the result.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Largest LoRA rank.
    pub max_rank: usize,
    /// Largest update file that may be made from the result (bytes).
    pub max_bytes: u64,
}

/// An adapter that fits the model.
#[derive(Debug, Clone)]
pub struct Bound {
    /// `<layer>.lora_A.weight` / `<layer>.lora_B.weight` pairs with this model's layer names.
    pub tensors: Vec<AdapterTensor>,
    /// Strength times 1000, as an update manifest stores it: the change is `alpha / rank * B * A`.
    pub alpha_milli: u64,
    pub rank: usize,
    /// Changed layers of this model.
    pub targets: usize,
    /// Layers whose rows were put in the order this model file uses.
    pub reordered: usize,
    /// Layers of the adapter that this model stores in separate parts and that were split accordingly.
    pub split: usize,
    /// The update id of the original `.nxu`, when it was one.
    pub parent: Option<String>,
    /// How the numbers are stored in the result.
    pub dtype: Dt,
}

/// Why an adapter cannot be used on a model. `code` is stable; the desktop turns it into a sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub code: &'static str,
    /// A layer or option name in plain characters, when it helps.
    pub detail: Option<String>,
}

impl Refused {
    fn new(code: &'static str) -> Self {
        Self { code, detail: None }
    }

    /// With a name from the adapter.
    ///
    /// SECURITY: the name is a stranger's text, so only plain characters of a bounded length are kept (CWE-117,
    /// CWE-79).
    fn at(code: &'static str, name: &str) -> Self {
        let plain: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            .take(120)
            .collect();
        Self {
            code,
            detail: (!plain.is_empty()).then_some(plain),
        }
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.detail {
            Some(d) => write!(f, "{}:{d}", self.code),
            None => f.write_str(self.code),
        }
    }
}

type BResult<T> = Result<T, Refused>;

// -----------------------------------------------------------------------------
// Row order
// -----------------------------------------------------------------------------

/// Which file format the adapter's query and key rows are ordered for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowsOf {
    /// The adapter was made for this very file.
    ThisFile,
    HuggingFace,
    LlamaCpp,
    /// It does not say.
    Unknown,
}

/// What has to happen to the rows of a query or key projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rows {
    Keep,
    /// From Hugging Face order (position pairs `i`, `i + d/2` of each head) to llama.cpp order (`2i`, `2i + 1`).
    ToLlamaCpp,
    /// The other way round.
    ToHuggingFace,
}

/// How a model family's query and key rows differ between its Hugging Face files and its GGUF files.
///
/// Read from llama.cpp's converter (`conversion/*.py`, checked 2026-12-22): the classes that call
/// `LlamaModel.permute` reorder them; the others copy them as they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FamilyRows {
    Reordered,
    Same,
    /// Not known here: nothing is guessed.
    Unknown,
}

fn family_rows(family: &str) -> FamilyRows {
    let f = family.to_ascii_lowercase().replace('-', "_");
    match f.strip_suffix("_text").unwrap_or(&f) {
        "llama" | "mistral" | "mixtral" | "mistral3" | "ministral3" | "granite" | "granitemoe"
        | "granitehybrid" | "granitemoehybrid" | "smollm3" | "arcee" | "olmo" | "minicpm"
        | "xverse" | "deci" | "deepseek" => FamilyRows::Reordered,
        "qwen2" | "qwen2moe" | "qwen2_moe" | "qwen3" | "qwen3moe" | "qwen3_moe" | "qwen3vl"
        | "qwen3_vl" | "qwen3vlmoe" | "qwen3_vl_moe" | "qwen2vl" | "qwen2_vl" | "qwen25vl"
        | "qwen2_5_vl" | "qwen35" | "qwen3_5" | "qwen35moe" | "qwen3_5_moe" | "gemma"
        | "gemma2" | "gemma3" | "gemma3n" | "gemma4" | "phi3" | "gpt_oss" | "lfm2" | "glm4"
        | "deepseek2" | "deepseek_v2" | "deepseek_v3" | "command_r" | "cohere" | "cohere2"
        | "llama4" => FamilyRows::Same,
        _ => FamilyRows::Unknown,
    }
}

/// What to do with the rows of a changed query or key projection, or `None` when it cannot be told.
///
/// * `arch` - the model's architecture; `rope_interleaved` is true only for models that came from a GGUF file.
/// * `from_safetensors` - the model came from Hugging Face safetensors.
///
/// SECURITY: an adapter whose order is not known is refused, never applied on a guess: with the wrong order every
/// number is valid and the model still answers, only worse (CWE-754).
fn rows_action(arch: &ArchitectureConfig, from_safetensors: bool, adapter: RowsOf) -> Option<Rows> {
    let llama_cpp = arch.rope_interleaved;
    let same_format = matches!(
        (adapter, llama_cpp),
        (RowsOf::HuggingFace, false) | (RowsOf::LlamaCpp, true)
    );
    if adapter == RowsOf::ThisFile {
        return Some(Rows::Keep);
    }
    // The GLM-4 vision builds are the exception inside their family: llama.cpp reorders their rows in a third way.
    if arch.family == "glm4" && !llama_cpp && !from_safetensors {
        return (adapter == RowsOf::LlamaCpp).then_some(Rows::Keep);
    }
    match family_rows(&arch.family) {
        FamilyRows::Same => Some(Rows::Keep),
        _ if same_format => Some(Rows::Keep),
        FamilyRows::Reordered => match adapter {
            RowsOf::HuggingFace => Some(Rows::ToLlamaCpp),
            RowsOf::LlamaCpp => Some(Rows::ToHuggingFace),
            _ => None,
        },
        FamilyRows::Unknown => None,
    }
}

/// The new order of `rows` rows with `head_dim` rows per head: row `k` of the result is row `order[k]` of the input.
fn row_order(action: Rows, rows: usize, head_dim: usize) -> BResult<Option<Vec<usize>>> {
    if action == Rows::Keep {
        return Ok(None);
    }
    if head_dim == 0 || !rows.is_multiple_of(head_dim) {
        return Err(Refused::new("row_order_unknown"));
    }
    let to_llama_cpp = crate::grow_native::rope_neox_to_norm_order(rows, rows / head_dim)
        .map_err(|_| Refused::new("row_order_unknown"))?;
    if action == Rows::ToLlamaCpp {
        return Ok(Some(to_llama_cpp));
    }
    let mut back = vec![0usize; rows];
    for (new, old) in to_llama_cpp.into_iter().enumerate() {
        back[old] = new;
    }
    Ok(Some(back))
}

// -----------------------------------------------------------------------------
// Strength and training options
// -----------------------------------------------------------------------------

/// The strength as `alpha * 1000` in the range an update allows, and the power of two by which the B values have to
/// be multiplied to make up for the rest (1 for nearly every adapter).
fn strength(alpha: f64) -> BResult<(u64, f32)> {
    let bad = || Refused::new("bad_strength");
    if !(alpha.is_finite() && alpha > 0.0) {
        return Err(bad());
    }
    let (mut a, mut by) = (alpha, 1.0f32);
    // Powers of two move between the two without rounding.
    while a > 1000.0 {
        a /= 2.0;
        by *= 2.0;
        if by > 1.0e6 {
            return Err(bad());
        }
    }
    while a < 1.0 {
        a *= 2.0;
        by /= 2.0;
        if by < 1.0e-6 {
            return Err(bad());
        }
    }
    Ok(((a * 1000.0).round() as u64, by))
}

/// PEFT options that say nothing about how the saved numbers are used, or that are read elsewhere in this file. Every
/// other option refuses the adapter when it is switched on: `use_dora`, `rank_pattern`, `modules_to_save`,
/// `alora_invocation_tokens`, `lora_bias` and the like change what the adapter does.
///
/// The configs of the starting methods (`loftq_config` and so on) only count together with `init_lora_weights`, which
/// is checked on its own. Read from PEFT's `LoraConfig` on 2026-12-22.
const HARMLESS_OPTIONS: [&str; 27] = [
    "astra_config",
    "auto_mapping",
    "base_model_name_or_path",
    "bias",
    "corda_config",
    "ensure_weight_tying",
    "eva_config",
    "exclude_modules",
    "inference_mode",
    "init_lora_weights",
    "layers_pattern",
    "layers_to_transform",
    "loftq_config",
    "lora_alpha",
    "lora_dropout",
    "lora_ga_config",
    "megatron_core",
    "peft_type",
    "peft_version",
    "qalora_group_size",
    "r",
    "revision",
    "runtime_config",
    "target_modules",
    "task_type",
    "use_rslora",
    "velora_config",
];

/// Starting methods that leave the base model as it is.
const PLAIN_STARTS: [&str; 5] = ["gaussian", "eva", "orthogonal", "mica", "nora"];
/// Starting methods that change the base model's own weights first: the saved factors then belong to weights nobody
/// but the trainer has.
const BASE_CHANGING_STARTS: [&str; 6] = ["pissa", "olora", "corda", "astra", "loftq", "lora_ga"];

/// True when an option is switched on: anything but `null`, `false`, zero and empty.
fn is_on(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// The stated rank and the effective alpha of a PEFT config.
///
/// SECURITY: the options are an allow-list. An option this version does not know refuses the adapter when it is
/// switched on (CWE-184): PEFT adds new variants often, and an adapter read without its option is a different one.
fn peft_strength(config: &[u8]) -> BResult<(usize, f64)> {
    let bad = |what: &str| Refused::at("bad_adapter_config", what);
    if config.len() as u64 > MAX_CONFIG_BYTES {
        return Err(bad("size"));
    }
    let v: Value = serde_json::from_slice(config).map_err(|_| bad("json"))?;
    let o = v.as_object().ok_or_else(|| bad("json"))?;
    let kind = o.get("peft_type").and_then(Value::as_str).unwrap_or("");
    if !kind.eq_ignore_ascii_case("lora") {
        return Err(Refused::at("option_unsupported", "peft_type"));
    }
    match o.get("bias") {
        None | Some(Value::Null) => {}
        Some(b) if b.as_str() == Some("none") => {}
        Some(_) => return Err(Refused::at("option_unsupported", "bias")),
    }
    match o.get("init_lora_weights") {
        None | Some(Value::Null) | Some(Value::Bool(_)) => {}
        Some(Value::String(s)) => {
            let s = s.to_ascii_lowercase();
            if BASE_CHANGING_STARTS.iter().any(|b| s.starts_with(b)) {
                return Err(Refused::at("base_changed_by_training", &s));
            }
            if !PLAIN_STARTS.contains(&s.as_str()) {
                return Err(Refused::at("option_unsupported", "init_lora_weights"));
            }
        }
        Some(_) => return Err(bad("init_lora_weights")),
    }
    if let Some((k, _)) = o
        .iter()
        .find(|(k, x)| !HARMLESS_OPTIONS.contains(&k.as_str()) && is_on(x))
    {
        return Err(Refused::at("option_unsupported", k));
    }
    let r = o
        .get("r")
        .and_then(Value::as_u64)
        .and_then(|r| usize::try_from(r).ok())
        .filter(|r| *r > 0)
        .ok_or_else(|| bad("r"))?;
    let alpha = o
        .get("lora_alpha")
        .and_then(Value::as_f64)
        .ok_or_else(|| bad("lora_alpha"))?;
    let rs = match o.get("use_rslora") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(bad("use_rslora")),
    };
    // rsLoRA divides by the square root of the rank instead of the rank.
    Ok((r, if rs { alpha * (r as f64).sqrt() } else { alpha }))
}

// -----------------------------------------------------------------------------
// Names
// -----------------------------------------------------------------------------

/// The layer a factor belongs to and whether it is A or B, from a safetensors factor name.
///
/// PEFT writes `<layer>.lora_A.weight`; some trainers keep the adapter's name (`<layer>.lora_A.default.weight`).
fn split_factor(name: &str) -> Option<(&str, bool)> {
    let n = nxu::normalise_adapter_name(name);
    for (suffix, is_a) in [
        (".lora_A.weight", true),
        (".lora_B.weight", false),
        (".lora_A.default.weight", true),
        (".lora_B.default.weight", false),
    ] {
        if let Some(stem) = n.strip_suffix(suffix) {
            return Some((stem, is_a));
        }
    }
    None
}

/// One layer of the adapter in this crate's naming.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Layer {
    /// `layers.N....weight`.
    One(String),
    /// Query, key and value in one matrix (Phi-3 and Phi-4): block index.
    Qkv(usize),
    /// The MLP's gate and up projections in one matrix (Phi-3, Phi-4, GLM-4): block index.
    GateUp(usize),
}

/// Maps a layer name of any of the three formats, without its `.weight`; `None` for a name this crate does not know.
fn layer_of(stem: &str) -> Option<Layer> {
    // Vision-language models wrap their language model.
    let wrapped;
    let stem = if let Some(rest) = stem.strip_prefix("model.language_model.") {
        wrapped = format!("model.{rest}");
        wrapped.as_str()
    } else {
        stem.strip_prefix("language_model.").unwrap_or(stem)
    };
    // `<...>layers.N.<tail>` of the Hugging Face names that the shared mapper does not know.
    let hf = ["model.layers.", "layers."]
        .iter()
        .find_map(|p| stem.strip_prefix(p))
        .and_then(|r| r.split_once('.'))
        .and_then(|(i, tail)| i.parse::<usize>().ok().map(|i| (i, tail)));
    if let Some((i, tail)) = hf {
        match tail {
            "self_attn.qkv_proj" => return Some(Layer::Qkv(i)),
            "mlp.gate_up_proj" => return Some(Layer::GateUp(i)),
            // DeepSeek's compressed attention.
            "self_attn.q_a_proj"
            | "self_attn.q_b_proj"
            | "self_attn.kv_a_proj_with_mqa"
            | "self_attn.kv_b_proj" => {
                let last = tail.trim_start_matches("self_attn.");
                return Some(Layer::One(format!("layers.{i}.attn.{last}.weight")));
            }
            _ => {}
        }
    }
    let (canon, role) = canonicalize_tensor_name(&format!("{stem}.weight"));
    match role {
        Some((i, r)) if r == "qkv_proj" => Some(Layer::Qkv(i)),
        Some(_) => Some(Layer::One(canon)),
        // Known, but outside the blocks: the caller refuses them by name.
        None if matches!(canon.as_str(), "token_embd.weight" | "output.weight") => {
            Some(Layer::One(canon))
        }
        None => None,
    }
}

/// True for the projections whose rows follow the position encoding.
fn has_position_rows(target: &str) -> bool {
    target.ends_with(".attn.q_proj.weight") || target.ends_with(".attn.k_proj.weight")
}

// -----------------------------------------------------------------------------
// Reading the three formats
// -----------------------------------------------------------------------------

/// Where the numbers of an adapter are read from.
enum Numbers<'a> {
    Nxu(&'a [u8], Box<ParsedUpdate>),
    Safetensors(StSource),
    Gguf(Box<GgufFile>),
}

impl Numbers<'_> {
    /// Stored type (when the result can keep it) and row-major shape of a factor.
    fn meta(&self, name: &str) -> BResult<(Option<Dt>, Vec<usize>)> {
        let bad = || Refused::at("adapter_unreadable", name);
        match self {
            Numbers::Nxu(_, p) => {
                let t = p.tensors.get(name).ok_or_else(bad)?;
                Ok((Some(t.dtype), t.shape.clone()))
            }
            Numbers::Safetensors(s) => {
                let (d, shape) = s.meta(name).map_err(|_| bad())?;
                Ok((Some(d), shape))
            }
            Numbers::Gguf(g) => {
                let t = g.tensor_info(name).ok_or_else(bad)?;
                let d = match t.ggml_type() {
                    Ok(GgmlType::F16) => Some(Dt::F16),
                    Ok(GgmlType::BF16) => Some(Dt::Bf16),
                    Ok(GgmlType::F32) => Some(Dt::F32),
                    _ => None,
                };
                Ok((d, t.row_major_shape.clone()))
            }
        }
    }

    /// The numbers of a factor, `count` of them.
    fn read(&self, name: &str, count: usize) -> BResult<Vec<f32>> {
        let bad = || Refused::at("adapter_unreadable", name);
        let v = match self {
            Numbers::Nxu(bytes, p) => p.tensor_f32(bytes, name).ok_or_else(bad)?,
            Numbers::Safetensors(s) => s.read(name).map_err(|_| bad())?,
            Numbers::Gguf(g) => g.read_tensor_f32(name).map_err(|_| bad())?,
        };
        // SECURITY: the length is checked again before the rows are cut (CWE-125).
        if v.len() != count {
            return Err(bad());
        }
        Ok(v)
    }
}

/// The names of the two factors of each layer.
type Pairs = BTreeMap<String, (Option<String>, Option<String>)>;

/// Files a factor name under its layer; a second one for the same place is refused.
fn put(pairs: &mut Pairs, layer: &str, is_a: bool, name: &str) -> BResult<()> {
    let e = pairs.entry(layer.to_string()).or_default();
    let slot = if is_a { &mut e.0 } else { &mut e.1 };
    if slot.replace(name.to_string()).is_some() {
        return Err(Refused::at("not_plain_lora", layer));
    }
    Ok(())
}

/// The issue time written in a `.nxu` header, before anything about the file is trusted.
///
/// A shared update may be older than the 30 days an update lives in network mode; the person chose it, so it is
/// checked as of the day it was made. SECURITY: the time is only the clock for the validity window. The signature
/// covers it, so an update with a changed time is refused right after (CWE-347).
fn stated_issue_time(bytes: &[u8]) -> Option<i64> {
    let n = u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?);
    // SECURITY: the verifier's own header limit, before parsing (CWE-400).
    if n > nxu::MAX_HEADER_BYTES {
        return None;
    }
    let header: Value = serde_json::from_slice(bytes.get(8..8 + n as usize)?).ok()?;
    let manifest: Value = serde_json::from_str(header["__metadata__"]["nxu"].as_str()?).ok()?;
    manifest["issued_at"].as_i64()
}

/// An adapter opened and described the same way for all three formats.
struct Opened<'a> {
    numbers: Numbers<'a>,
    pairs: Pairs,
    /// Rank stated outside the tensors, which they must then have.
    stated_rank: Option<usize>,
    /// Effective alpha; `None` means "as strong as the rank", so a scale of 1.
    alpha: Option<f64>,
    parent: Option<String>,
    gguf: bool,
}

fn open_nxu<'a>(bytes: &'a [u8], limits: &Limits) -> BResult<Opened<'a>> {
    let mut policy = VerifyPolicy::at(stated_issue_time(bytes).unwrap_or(0));
    policy.max_update_bytes = limits.max_bytes;
    policy.max_rank = limits.max_rank as u64;
    // SECURITY: structure, canonical form and signature of the original come first (CWE-345, CWE-347).
    let p = nxu::parse_and_authenticate(bytes, &policy)
        .map_err(|r| Refused::at("update_refused", r.code()))?;
    let mut pairs = Pairs::new();
    for name in p.tensors.keys() {
        let (layer, is_a) =
            split_factor(name).ok_or_else(|| Refused::at("not_plain_lora", name))?;
        put(&mut pairs, layer, is_a, name)?;
    }
    Ok(Opened {
        pairs,
        stated_rank: Some(p.manifest.rank as usize),
        alpha: Some(p.manifest.alpha_milli as f64 / 1000.0),
        parent: Some(p.update_id.clone()),
        numbers: Numbers::Nxu(bytes, Box::new(p)),
        gguf: false,
    })
}

fn open_peft<'a>(weights: &Path, config: &[u8]) -> BResult<Opened<'a>> {
    let (r, alpha) = peft_strength(config)?;
    let src = StSource::open(weights).map_err(|_| Refused::new("adapter_unreadable"))?;
    let mut pairs = Pairs::new();
    for name in src.names() {
        // Anything else (bias, magnitude vectors, whole saved layers) is part of the adapter too, so it cannot be
        // left out.
        let (layer, is_a) =
            split_factor(&name).ok_or_else(|| Refused::at("not_plain_lora", &name))?;
        put(&mut pairs, layer, is_a, &name)?;
    }
    Ok(Opened {
        pairs,
        stated_rank: Some(r),
        alpha: Some(alpha),
        parent: None,
        numbers: Numbers::Safetensors(src),
        gguf: false,
    })
}

fn open_gguf<'a>(path: &Path) -> BResult<Opened<'a>> {
    let g = GgufFile::open(path).map_err(|_| Refused::new("adapter_unreadable"))?;
    let text = |k: &str| g.get_meta(k).and_then(|v| v.as_str()).unwrap_or("");
    if text("general.type") != "adapter" || text("adapter.type") != "lora" {
        return Err(Refused::new("not_plain_lora"));
    }
    // An "activated" LoRA works only after certain tokens; here it would always work.
    if g.get_meta("adapter.alora.invocation_tokens").is_some() {
        return Err(Refused::at("option_unsupported", "alora_invocation_tokens"));
    }
    let alpha = g
        .get_meta("adapter.lora.alpha")
        .and_then(|v| v.as_f32())
        .map(f64::from)
        // llama.cpp treats a missing or zero alpha as a scale of 1.
        .filter(|a| *a != 0.0);
    let mut pairs = Pairs::new();
    for t in &g.tensors {
        let hit = [(".weight.lora_a", true), (".weight.lora_b", false)]
            .iter()
            .find_map(|(s, a)| t.name.strip_suffix(s).map(|l| (l, *a)));
        let (layer, is_a) = hit.ok_or_else(|| Refused::at("not_plain_lora", &t.name))?;
        put(&mut pairs, layer, is_a, &t.name)?;
    }
    Ok(Opened {
        pairs,
        stated_rank: None,
        alpha,
        parent: None,
        numbers: Numbers::Gguf(Box::new(g)),
        gguf: true,
    })
}

// -----------------------------------------------------------------------------
// The plan and its execution
// -----------------------------------------------------------------------------

/// One layer of the model that a pair of factors changes.
struct Part {
    target: String,
    /// First row of the adapter's B that belongs to it.
    from: usize,
    rows: usize,
    order: Option<Vec<usize>>,
}

/// One pair of factors and where it goes.
struct Planned {
    a: String,
    b: String,
    inp: usize,
    out: usize,
    parts: Vec<Part>,
}

/// Fits `adapter` to `model`.
///
/// * `model` - the opened model file the adapter shall change.
/// * `model_sha256` - the identity the update will be made for (its generations' base digest); a `.nxu` made for the
///   same identity needs no row change.
///
/// # Errors
/// The first problem, as a [`Refused`]. Nothing is applied in part: either every layer of the adapter fits, or the
/// adapter is refused.
///
/// # Security
/// See the file header. The caller must sign the result and pass it through the `.nxu` verifier before use.
pub fn bind(
    adapter: &Adapter<'_>,
    model: &NexusFile,
    model_sha256: &str,
    limits: &Limits,
) -> BResult<Bound> {
    let opened = match adapter {
        Adapter::Nxu(bytes) => open_nxu(bytes, limits)?,
        Adapter::Peft { weights, config } => open_peft(weights, config)?,
        Adapter::Gguf(path) => open_gguf(path)?,
    };
    if opened.pairs.is_empty() {
        return Err(Refused::new("not_plain_lora"));
    }
    let made_for_this =
        matches!(&opened.numbers, Numbers::Nxu(_, p) if p.manifest.base.sha256 == model_sha256);
    let arch = &model.manifest().architecture;
    let from_safetensors = model.manifest().source.format.starts_with("safetensors");

    // 1. The plan: names, sizes and row orders, from the headers alone.
    let mut plan: Vec<Planned> = Vec::with_capacity(opened.pairs.len());
    let mut seen = std::collections::BTreeSet::new();
    let mut rank: Option<usize> = opened.stated_rank;
    let mut types: Vec<Option<Dt>> = Vec::new();
    let mut values: u64 = 0;
    let mut split = 0usize;
    for (layer, names) in &opened.pairs {
        let (Some(a), Some(b)) = names else {
            return Err(Refused::at("not_plain_lora", layer));
        };
        let (ta, sa) = opened.numbers.meta(a)?;
        let (tb, sb) = opened.numbers.meta(b)?;
        types.push(ta);
        types.push(tb);
        // SECURITY: plain matrices with one rank throughout; the sizes are used for every later cut (CWE-125).
        let (&[ra, inp], &[out, rb]) = (sa.as_slice(), sb.as_slice()) else {
            return Err(Refused::at("not_plain_lora", layer));
        };
        if ra == 0 || ra != rb {
            return Err(Refused::at("not_plain_lora", layer));
        }
        if rank.is_some_and(|r| r != ra) {
            return Err(Refused::at("rank_mismatch", layer));
        }
        if ra > limits.max_rank {
            return Err(Refused::at("rank_too_high", &ra.to_string()));
        }
        rank = Some(ra);
        let mut parts = parts_of(layer, opened.gguf, inp, out, model)?;
        if parts.len() > 1 {
            split += 1;
        }
        // The naming tells which kind of model file the adapter was trained on. This crate's own names
        // (`layers.N.attn.q_proj`) are used for both kinds, so they tell nothing.
        let rows_of = if made_for_this {
            RowsOf::ThisFile
        } else if layer.starts_with("blk.") {
            RowsOf::LlamaCpp
        } else if layer.contains(".self_attn.") {
            RowsOf::HuggingFace
        } else {
            RowsOf::Unknown
        };
        for p in &mut parts {
            if !seen.insert(p.target.clone()) {
                return Err(Refused::at("not_plain_lora", layer));
            }
            if has_position_rows(&p.target) {
                let act = rows_action(arch, from_safetensors, rows_of)
                    .ok_or_else(|| Refused::at("row_order_unknown", &arch.family))?;
                p.order = row_order(act, p.rows, arch.head_dim)?;
            }
            values = values.saturating_add((ra as u64).saturating_mul((inp + p.rows) as u64));
        }
        if seen.len() > nxu::MAX_TARGETS {
            return Err(Refused::new("too_many_layers"));
        }
        plan.push(Planned {
            a: a.clone(),
            b: b.clone(),
            inp,
            out,
            parts,
        });
    }
    let rank = rank.ok_or_else(|| Refused::new("not_plain_lora"))?;
    let (alpha_milli, by) = strength(opened.alpha.unwrap_or(rank as f64))?;

    // 2. How the numbers are stored: as they are when that is half precision, otherwise in full precision while that
    //    stays small. SECURITY: the size is settled before the first number is read (CWE-770).
    let all = |d: Dt| by == 1.0 && types.iter().all(|t| *t == Some(d));
    let dtype = if all(Dt::F16) {
        Dt::F16
    } else if all(Dt::Bf16) {
        Dt::Bf16
    } else if values.saturating_mul(4) <= FULL_PRECISION_BYTES.min(limits.max_bytes) {
        Dt::F32
    } else {
        Dt::F16
    };
    let size = values
        .saturating_mul(dtype.bytes() as u64)
        .saturating_add(HEADER_ROOM);
    if size > limits.max_bytes || values > crate::lora_overlay::MAX_OVERLAY_VALUES as u64 {
        return Err(Refused::at(
            "adapter_too_large",
            &format!("{}", size.div_ceil(1024 * 1024)),
        ));
    }

    // 3. The numbers.
    let (mut tensors, mut reordered) = (Vec::with_capacity(seen.len() * 2), 0usize);
    for p in &plan {
        let a = opened.numbers.read(&p.a, rank * p.inp)?;
        let mut b = opened.numbers.read(&p.b, p.out * rank)?;
        if by != 1.0 {
            b.iter_mut().for_each(|x| *x *= by);
        }
        for part in &p.parts {
            let own = &b[part.from * rank..(part.from + part.rows) * rank];
            let rows = match &part.order {
                None => own.to_vec(),
                Some(order) => {
                    reordered += 1;
                    order
                        .iter()
                        .flat_map(|&i| own[i * rank..(i + 1) * rank].iter().copied())
                        .collect()
                }
            };
            let stem = part.target.trim_end_matches(".weight");
            tensors.push(AdapterTensor {
                name: format!("{stem}.lora_A.weight"),
                dtype,
                shape: vec![rank, p.inp],
                data: encode(dtype, &a),
            });
            tensors.push(AdapterTensor {
                name: format!("{stem}.lora_B.weight"),
                dtype,
                shape: vec![part.rows, rank],
                data: encode(dtype, &rows),
            });
        }
    }
    Ok(Bound {
        targets: seen.len(),
        tensors,
        alpha_milli,
        rank,
        reordered,
        split,
        parent: opened.parent,
        dtype,
    })
}

/// The layers of `model` that the adapter's `layer` (with `inp` inputs and `out` outputs) changes.
///
/// A matrix that holds several projections is split at the model's own sizes: with `B = [B1; B2]` the change of
/// part `i` is `Bi * A`, so this is exact.
fn parts_of(
    layer: &str,
    gguf: bool,
    inp: usize,
    out: usize,
    model: &NexusFile,
) -> BResult<Vec<Part>> {
    let missing = || Refused::at("layer_missing", layer);
    let sizes = |target: &str| -> Option<(usize, usize)> {
        match model.tensor_entry(target)?.shape.as_slice() {
            &[rows, cols] => Some((rows, cols)),
            _ => None,
        }
    };
    let mapped = layer_of(layer).ok_or_else(|| Refused::at("layer_unknown", layer))?;
    let mut targets: Vec<String> = match &mapped {
        Layer::One(t) => vec![t.clone()],
        Layer::Qkv(i) => ["q", "k", "v"]
            .iter()
            .map(|p| format!("layers.{i}.attn.{p}_proj.weight"))
            .collect(),
        Layer::GateUp(i) => gate_up(*i),
    };
    // SECURITY: the update allow-list, on this crate's names (CWE-184): embeddings, norms and the output head can
    // never be changed.
    if targets.iter().any(|t| !nxu::is_allowed_target(t)) {
        return Err(Refused::at("layer_not_allowed", layer));
    }
    // Phi-3, Phi-4 and GLM-4 GGUF files keep gate and up in one matrix that is called `ffn_up`.
    if let (Layer::One(t), true) = (&mapped, gguf) {
        let block = t
            .strip_prefix("layers.")
            .and_then(|r| r.strip_suffix(".mlp.up_proj.weight"))
            .and_then(|i| i.parse::<usize>().ok());
        let fused = matches!(
            model.manifest().architecture.family.as_str(),
            "phi3" | "glm4"
        );
        if let (Some(i), true) = (block, fused) {
            let one = sizes(t).ok_or_else(missing)?;
            if out != one.0 {
                targets = gate_up(i);
            }
        }
    }
    let mut parts = Vec::with_capacity(targets.len());
    let mut from = 0usize;
    for target in targets {
        let (rows, cols) = sizes(&target).ok_or_else(missing)?;
        if cols != inp {
            return Err(Refused::at("shape_mismatch", layer));
        }
        parts.push(Part {
            target,
            from,
            rows,
            order: None,
        });
        from = from
            .checked_add(rows)
            .ok_or_else(|| Refused::at("shape_mismatch", layer))?;
    }
    // SECURITY: the parts must use up every row, or the split is a wrong guess (CWE-20, CWE-125).
    if from != out {
        return Err(Refused::at("shape_mismatch", layer));
    }
    Ok(parts)
}

/// Gate first, then up: the order of both Hugging Face's and llama.cpp's fused matrix.
fn gate_up(i: usize) -> Vec<String> {
    vec![
        format!("layers.{i}.mlp.gate_proj.weight"),
        format!("layers.{i}.mlp.up_proj.weight"),
    ]
}

// -----------------------------------------------------------------------------
// Tests of the rules; whole adapters against real engines are in `tests/adapter_bind.rs`
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn config(extra: Value) -> Vec<u8> {
        let mut v = json!({
            "peft_type": "LORA", "r": 16, "lora_alpha": 32, "bias": "none", "init_lora_weights": true,
            "target_modules": ["q_proj"], "megatron_core": "megatron.core", "qalora_group_size": 16,
            "rank_pattern": {}, "alpha_pattern": {}, "loftq_config": {}, "use_dora": false,
            "modules_to_save": null, "layer_replication": null, "peft_version": "0.22.0",
            "auto_mapping": {"unsloth_fixed": true}, "lora_dropout": 0.05,
        });
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        serde_json::to_vec(&v).unwrap()
    }

    #[test]
    fn a_plain_config_gives_rank_and_strength() {
        assert_eq!(peft_strength(&config(json!({}))).unwrap(), (16, 32.0));
        // rsLoRA: alpha / sqrt(16) instead of alpha / 16.
        assert_eq!(
            peft_strength(&config(json!({"use_rslora": true}))).unwrap(),
            (16, 128.0)
        );
        for start in [
            json!(false),
            json!("gaussian"),
            json!("eva"),
            json!("orthogonal"),
        ] {
            assert!(peft_strength(&config(json!({"init_lora_weights": start}))).is_ok());
        }
    }

    #[test]
    fn an_option_that_changes_the_adapter_refuses_it() {
        let refused = |extra: Value| peft_strength(&config(extra)).unwrap_err();
        for (extra, name) in [
            (json!({"use_dora": true}), "use_dora"),
            (json!({"rank_pattern": {"q_proj": 4}}), "rank_pattern"),
            (json!({"alpha_pattern": {"q_proj": 4}}), "alpha_pattern"),
            (json!({"modules_to_save": ["lm_head"]}), "modules_to_save"),
            (json!({"fan_in_fan_out": true}), "fan_in_fan_out"),
            (
                json!({"alora_invocation_tokens": [1, 2]}),
                "alora_invocation_tokens",
            ),
            (json!({"layer_replication": [[0, 4]]}), "layer_replication"),
            (json!({"lora_bias": true}), "lora_bias"),
            (
                json!({"trainable_token_indices": [3]}),
                "trainable_token_indices",
            ),
            (json!({"bias": "all"}), "bias"),
            (json!({"peft_type": "LOHA"}), "peft_type"),
            (
                json!({"init_lora_weights": "something"}),
                "init_lora_weights",
            ),
            // An option this version has never heard of.
            (json!({"an_option_of_2027": 0.5}), "an_option_of_2027"),
        ] {
            let e = refused(extra);
            assert_eq!(e.code, "option_unsupported", "{name}");
            assert_eq!(e.detail.as_deref(), Some(name));
        }
        // The saved factors belong to base weights that only the trainer has.
        for start in [
            "pissa",
            "pissa_niter_16",
            "OLoRA",
            "corda",
            "astra",
            "loftq",
            "lora_ga",
        ] {
            assert_eq!(
                refused(json!({"init_lora_weights": start})).code,
                "base_changed_by_training",
                "{start}"
            );
        }
        // Switched off, unknown options do no harm.
        assert!(peft_strength(&config(
            json!({"an_option_of_2027": null, "another": false, "third": [], "fourth": 0})
        ))
        .is_ok());
    }

    #[test]
    fn a_broken_config_is_refused_without_a_panic() {
        for bad in [
            &b""[..],
            b"[]",
            b"null",
            b"{",
            b"\xff\xfe",
            br#"{"peft_type":"LORA"}"#,
            br#"{"peft_type":"LORA","r":0,"lora_alpha":1}"#,
            br#"{"peft_type":"LORA","r":-1,"lora_alpha":1}"#,
            br#"{"peft_type":"LORA","r":8}"#,
            br#"{"peft_type":"LORA","r":8,"lora_alpha":"8"}"#,
            br#"{"peft_type":"LORA","r":8,"lora_alpha":8,"use_rslora":"yes"}"#,
            br#"{"peft_type":"LORA","r":8,"lora_alpha":8,"init_lora_weights":3}"#,
        ] {
            let e = peft_strength(bad).unwrap_err();
            assert_eq!(
                e.code,
                "bad_adapter_config",
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        assert_eq!(
            peft_strength(br#"{"r":8}"#).unwrap_err().code,
            "option_unsupported"
        );
        // SECURITY: a config of absurd size or depth.
        let long = vec![b' '; MAX_CONFIG_BYTES as usize + 1];
        assert_eq!(peft_strength(&long).unwrap_err().code, "bad_adapter_config");
        let deep = "[".repeat(100_000);
        assert_eq!(
            peft_strength(deep.as_bytes()).unwrap_err().code,
            "bad_adapter_config"
        );
    }

    #[test]
    fn the_strength_stays_in_range_without_losing_value() {
        assert_eq!(strength(32.0).unwrap(), (32_000, 1.0));
        assert_eq!(strength(1000.0).unwrap(), (1_000_000, 1.0));
        assert_eq!(strength(1.0).unwrap(), (1_000, 1.0));
        for alpha in [2048.0, 5000.0, 0.25, 0.013, 16.0 * 8f64.sqrt()] {
            let (milli, by) = strength(alpha).unwrap();
            assert!((1_000..=1_000_000).contains(&milli), "{alpha}");
            let back = milli as f64 / 1000.0 * f64::from(by);
            assert!((back / alpha - 1.0).abs() < 5.0e-4, "{alpha} became {back}");
        }
        for bad in [0.0, -1.0, f64::NAN, f64::INFINITY, 1.0e12, 1.0e-12] {
            assert_eq!(strength(bad).unwrap_err().code, "bad_strength", "{bad}");
        }
    }

    #[test]
    fn layer_names_of_all_three_formats_are_mapped() {
        let one = |s: &str| Some(Layer::One(s.to_string()));
        for (name, want) in [
            (
                "model.layers.3.self_attn.q_proj",
                one("layers.3.attn.q_proj.weight"),
            ),
            (
                "model.layers.3.mlp.down_proj",
                one("layers.3.mlp.down_proj.weight"),
            ),
            ("blk.3.attn_output", one("layers.3.attn.o_proj.weight")),
            ("blk.3.ffn_gate", one("layers.3.mlp.gate_proj.weight")),
            ("layers.3.attn.v_proj", one("layers.3.attn.v_proj.weight")),
            // A vision-language model's text part, both spellings.
            (
                "model.language_model.layers.3.self_attn.v_proj",
                one("layers.3.attn.v_proj.weight"),
            ),
            (
                "language_model.model.layers.3.self_attn.v_proj",
                one("layers.3.attn.v_proj.weight"),
            ),
            // Experts of a mixture model, DeepSeek's compressed attention.
            (
                "model.layers.3.block_sparse_moe.experts.2.w2",
                one("layers.3.moe.experts.2.down_proj.weight"),
            ),
            (
                "model.layers.3.self_attn.q_a_proj",
                one("layers.3.attn.q_a_proj.weight"),
            ),
            (
                "model.layers.3.self_attn.kv_a_proj_with_mqa",
                one("layers.3.attn.kv_a_proj_with_mqa.weight"),
            ),
            ("model.layers.3.self_attn.qkv_proj", Some(Layer::Qkv(3))),
            ("blk.3.attn_qkv", Some(Layer::Qkv(3))),
            ("model.layers.3.mlp.gate_up_proj", Some(Layer::GateUp(3))),
            ("lm_head", one("output.weight")),
            ("model.embed_tokens", one("token_embd.weight")),
            ("model.layers.3.something.else", None),
            ("vision_tower.blocks.1.attn.q_proj", None),
            (
                "model.layers.99999999999999999999999.self_attn.q_proj",
                None,
            ),
            ("", None),
            ("../../etc/passwd", None),
        ] {
            assert_eq!(layer_of(name), want, "{name}");
        }
        for (name, want) in [
            (
                "base_model.model.model.layers.0.mlp.up_proj.lora_A.weight",
                Some(true),
            ),
            (
                "base_model.model.model.layers.0.mlp.up_proj.lora_B.default.weight",
                Some(false),
            ),
            ("model.layers.0.mlp.up_proj.lora_B.weight", Some(false)),
            (
                "base_model.model.model.layers.0.mlp.up_proj.lora_magnitude_vector",
                None,
            ),
            ("base_model.model.lm_head.weight", None),
            (
                "base_model.model.model.layers.0.mlp.up_proj.lora_A.other.weight",
                None,
            ),
        ] {
            assert_eq!(split_factor(name).map(|(_, a)| a), want, "{name}");
        }
    }

    /// A Llama-shaped architecture of another family, from a GGUF file or not.
    fn arch(family: &str, gguf: bool) -> ArchitectureConfig {
        serde_json::from_value(json!({
            "kind": "dense_transformer", "family": family, "vocab_size": 128, "hidden_size": 64,
            "num_layers": 2, "num_attention_heads": 4, "num_kv_heads": 2, "head_dim": 16,
            "intermediate_size": 128, "max_seq_len": 512, "rms_norm_eps": 1e-5, "rope_theta": 10000.0,
            "rope_interleaved": gguf, "tie_word_embeddings": false
        }))
        .unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn query_and_key_rows_are_only_moved_where_the_formats_differ() {
        use RowsOf::{HuggingFace, LlamaCpp, ThisFile, Unknown};
        let act =
            |family: &str, gguf: bool, from: RowsOf| rows_action(&arch(family, gguf), !gguf, from);
        for f in [
            "llama",
            "mistral",
            "ministral3",
            "granite",
            "granitemoehybrid",
            "smollm3",
        ] {
            assert_eq!(act(f, true, HuggingFace), Some(Rows::ToLlamaCpp), "{f}");
            assert_eq!(act(f, false, LlamaCpp), Some(Rows::ToHuggingFace), "{f}");
            assert_eq!(act(f, true, LlamaCpp), Some(Rows::Keep), "{f}");
            assert_eq!(act(f, false, HuggingFace), Some(Rows::Keep), "{f}");
            assert_eq!(act(f, true, Unknown), None, "{f}");
            assert_eq!(act(f, false, Unknown), None, "{f}");
        }
        for f in [
            "qwen2",
            "qwen3_moe",
            "gemma3_text",
            "phi3",
            "gpt-oss",
            "deepseek_v3",
            "glm4",
        ] {
            for gguf in [true, false] {
                for from in [HuggingFace, LlamaCpp, Unknown] {
                    assert_eq!(act(f, gguf, from), Some(Rows::Keep), "{f}");
                }
            }
        }
        // A family this file knows nothing about: only within one format, never a guess across.
        assert_eq!(act("brandnew", false, HuggingFace), Some(Rows::Keep));
        assert_eq!(act("brandnew", true, LlamaCpp), Some(Rows::Keep));
        assert_eq!(act("brandnew", true, HuggingFace), None);
        assert_eq!(act("brandnew", false, LlamaCpp), None);
        assert_eq!(act("brandnew", true, Unknown), None);
        // Made for this very file: whatever it is, the rows are right.
        assert_eq!(act("brandnew", true, ThisFile), Some(Rows::Keep));
        // A GLM-4 vision build from a GGUF file (its rows are ordered in a third way).
        let glm = arch("glm4", false);
        assert_eq!(rows_action(&glm, false, HuggingFace), None);
        assert_eq!(rows_action(&glm, false, LlamaCpp), Some(Rows::Keep));
    }

    #[test]
    fn the_two_row_orders_undo_each_other() {
        let there = row_order(Rows::ToLlamaCpp, 32, 8).unwrap().unwrap();
        // Position pairs of head 0: (0, 4), (1, 5), ... in Hugging Face files, neighbours in llama.cpp files.
        assert_eq!(&there[..8], &[0, 4, 1, 5, 2, 6, 3, 7]);
        assert_eq!(&there[8..12], &[8, 12, 9, 13]);
        let back = row_order(Rows::ToHuggingFace, 32, 8).unwrap().unwrap();
        let both: Vec<usize> = back.iter().map(|&i| there[i]).collect();
        assert_eq!(both, (0..32).collect::<Vec<_>>());
        assert_eq!(row_order(Rows::Keep, 31, 0).unwrap(), None);
        for (rows, head) in [(32, 0), (30, 8), (32, 7)] {
            assert_eq!(
                row_order(Rows::ToLlamaCpp, rows, head).unwrap_err().code,
                "row_order_unknown"
            );
        }
    }

    #[test]
    fn a_strangers_name_is_reduced_to_plain_characters() {
        let e = Refused::at("layer_unknown", "a\u{1b}[31m<b>\n../x y.z-1_2");
        assert_eq!(e.to_string(), "layer_unknown:a31mb..xy.z-1_2");
        assert_eq!(
            Refused::at("x", &"n".repeat(500)).detail.unwrap().len(),
            120
        );
        assert_eq!(Refused::at("x", "\u{202e}").to_string(), "x");
    }
}
