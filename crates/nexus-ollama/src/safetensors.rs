// =============================================================================
// File: crates/nexus-ollama/src/safetensors.rs
// Purpose: Zero-copy `memmap2` HuggingFace `.safetensors` reader supporting
//          single files, sharded `model.safetensors.index.json` checkpoints,
//          sibling `config.json` & `tokenizer.json` loading, and F32/F16/BF16/
//          I8/I16/I32/F64 tensor decoding.
// Inputs/Outputs: Maps `.safetensors` shard(s) read-only and yields metadata,
//                 zero-copy slices, FP32 tensor values, and tokenizer data.
// Trust Boundaries: Untrusted safetensors files, JSON headers, and shard index
//                   filenames (`weight_map` values).
// Security Controls:
//   - NIST SP 800-53 SI-10 (Information Input Validation).
//   - OWASP ASVS L2 V5.1 / V12.3 (Path Traversal): Strictly rejects directory
//     separators and `..` components in sharded index filenames (`CWE-22`).
//   - CWE-125 (Out-of-bounds Read): Validates `start <= end <= payload_len`.
//   - CWE-190 (Integer Overflow): Checked offset and element calculations.
//   - CWE-400 (Resource Exhaustion): Caps JSON header size to 100 MiB and
//     config/tokenizer JSON files to 64 MiB.
// Dependencies: `memmap2`, `serde`, `serde_json`, `crate::error`, `crate::quant`.
// =============================================================================

use crate::error::{fmt_err, Error, Result};
use crate::nexus_format::NexusTokenizer;
use crate::quant::GgmlType;
use memmap2::Mmap;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::path::{Path, PathBuf};

/// Maximum safetensors JSON header size (100 MiB, `CWE-400`).
pub const MAX_SAFETENSORS_HEADER_BYTES: u64 = 100 * 1024 * 1024;
/// Maximum sibling `config.json` / `tokenizer.json` / index JSON size (64 MiB, `CWE-400`).
pub const MAX_SIDECAR_JSON_BYTES: u64 = 64 * 1024 * 1024;

/// Metadata for a single tensor in a single or sharded `.safetensors` checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetensorsTensorInfo {
    /// Tensor name (e.g., `model.layers.0.self_attn.q_proj.weight`).
    pub name: String,
    /// Safetensors dtype string (`F32`, `F16`, `BF16`, `I8`, `I16`, `I32`, `F64`, `U8`).
    pub dtype: String,
    /// Row-major tensor shape.
    pub shape: Vec<usize>,
    /// Index into `SafetensorsModel::shards`.
    pub shard_idx: usize,
    /// Absolute byte offset in the shard file.
    pub abs_offset: usize,
    /// Exact byte length of tensor payload.
    pub byte_len: usize,
    /// Total element count.
    pub num_elements: usize,
}

/// Zero-copy memory-mapped single or sharded `.safetensors` model checkpoint.
pub struct SafetensorsModel {
    /// Root path (either the `.safetensors` file or model directory).
    pub root_path: PathBuf,
    /// Merged `__metadata__` key-value pairs from safetensors header(s).
    pub metadata: BTreeMap<String, String>,
    /// Parsed sibling `config.json`, if present.
    pub config_json: Option<serde_json::Value>,
    /// Parsed sibling `tokenizer.json`, if present.
    pub tokenizer_json: Option<serde_json::Value>,
    /// Parsed sibling `tokenizer_config.json`, if present (only `add_bos_token` is used).
    pub tokenizer_config_json: Option<serde_json::Value>,
    /// Raw sibling SentencePiece `tokenizer.model`, read only when there is no
    /// `tokenizer.json` (mock audit MA-20); parsed as data by [`crate::spm`].
    pub tokenizer_model: Option<Vec<u8>>,
    /// Ordered tensor descriptors across all shards.
    pub tensors: Vec<SafetensorsTensorInfo>,
    /// Total size of all mapped shard files in bytes.
    pub total_file_bytes: u64,
    tensor_index: HashMap<String, usize>,
    shards: Vec<Mmap>,
    /// NFL-4: decode plans of logical tensors built from pre-quantised groups (GPTQ / AWQ / MLX / FP8), by name.
    dequant: HashMap<String, crate::prequant::DequantPlan>,
}

impl SafetensorsModel {
    /// Opens a `.safetensors` file, a `model.safetensors.index.json` file, or a
    /// directory containing `model.safetensors` / `model.safetensors.index.json`.
    ///
    /// # Security
    /// - CWE-22: Rejects path traversal in shard filenames referenced by `index.json`.
    /// - CWE-125 / CWE-190 / CWE-400: Bounds-checks all headers and data offsets.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref();
        let (base_dir, shard_paths) = resolve_shard_paths(p)?;

        let config_json = read_optional_json(&base_dir.join("config.json"))?;
        let tokenizer_json = read_optional_json(&base_dir.join("tokenizer.json"))?;
        // SECURITY: size-capped like the other sidecars (CWE-400); parsed as data only.
        let tokenizer_config_json = read_optional_json(&base_dir.join("tokenizer_config.json"))?;
        // SECURITY: size-capped (CWE-400) and only read when tokenizer.json is absent; it is
        // parsed by the bounds-checked protobuf reader in spm.rs, never executed.
        let tokenizer_model = if tokenizer_json.is_none() {
            let spm = base_dir.join("tokenizer.model");
            match fs::metadata(&spm) {
                Ok(m) if m.is_file() && m.len() <= crate::spm::MAX_SPM_BYTES => {
                    Some(fs::read(&spm)?)
                }
                _ => None,
            }
        } else {
            None
        };

        let mut metadata = BTreeMap::new();
        let mut tensors = Vec::new();
        let mut tensor_index = HashMap::new();
        let mut shards = Vec::with_capacity(shard_paths.len());
        let mut total_file_bytes = 0u64;

        // NFL-7: an ONNX export of a known model gives the same tensors from another container.
        if shard_paths.first().is_some_and(|p| is_onnx(p)) {
            let (tensors, shards, dequant) = open_onnx(&shard_paths)?;
            return Ok(Self {
                root_path: p.to_path_buf(),
                metadata,
                config_json,
                tokenizer_json,
                tokenizer_config_json,
                tokenizer_model,
                tensor_index: tensors
                    .iter()
                    .enumerate()
                    .map(|(i, t)| (t.name.clone(), i))
                    .collect(),
                total_file_bytes: shards.iter().map(|m| m.len() as u64).sum(),
                tensors,
                shards,
                dequant,
            });
        }

        for (shard_idx, shard_path) in shard_paths.iter().enumerate() {
            let file = File::open(shard_path)?;
            let file_len = file.metadata()?.len();
            if file_len < 8 {
                return fmt_err(format!(
                    "safetensors file '{}' too short ({file_len} bytes)",
                    shard_path.display()
                ));
            }
            total_file_bytes = total_file_bytes.saturating_add(file_len);

            // SAFETY: Read-only memory map of immutable weight shard.
            let mmap = unsafe { Mmap::map(&file)? };
            let data: &[u8] = &mmap;

            let header_len = u64::from_le_bytes(data[0..8].try_into().unwrap());
            // SECURITY: Bound JSON header allocation and validate against file size (CWE-400, CWE-125).
            if header_len > MAX_SAFETENSORS_HEADER_BYTES || header_len > file_len.saturating_sub(8)
            {
                return fmt_err(format!(
                    "safetensors header length {header_len} out of bounds for file size {file_len}"
                ));
            }
            let header_end = 8usize
                .checked_add(header_len as usize)
                .ok_or_else(|| Error::Format("safetensors header end overflow".into()))?;
            let header_val: serde_json::Value = serde_json::from_slice(&data[8..header_end])?;
            let header_obj = header_val
                .as_object()
                .ok_or_else(|| Error::Format("safetensors header root must be an object".into()))?;

            let payload_len = data.len().saturating_sub(header_end);
            let mut shard_intervals: Vec<(usize, usize, String)> = Vec::new();

            for (name, val) in header_obj {
                if name == "__metadata__" {
                    if let Some(meta_obj) = val.as_object() {
                        for (mk, mv) in meta_obj {
                            if let Some(ms) = mv.as_str() {
                                metadata.insert(mk.clone(), ms.to_string());
                            } else {
                                metadata.insert(mk.clone(), mv.to_string());
                            }
                        }
                    }
                    continue;
                }

                let t_obj = val.as_object().ok_or_else(|| {
                    Error::Format(format!("safetensors entry '{name}' is not an object"))
                })?;
                let dtype = t_obj
                    .get("dtype")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| Error::Format(format!("tensor '{name}' missing dtype")))?
                    .to_string();

                let shape_arr = t_obj
                    .get("shape")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| Error::Format(format!("tensor '{name}' missing shape")))?;
                let mut shape = Vec::with_capacity(shape_arr.len());
                for dim_v in shape_arr {
                    let d = dim_v.as_u64().ok_or_else(|| {
                        Error::Format(format!("tensor '{name}' invalid shape dim"))
                    })?;
                    let d_usize = usize::try_from(d)
                        .map_err(|_| Error::Format("tensor shape dimension overflow".into()))?;
                    shape.push(d_usize);
                }

                let offsets = t_obj
                    .get("data_offsets")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| {
                        Error::Format(format!("tensor '{name}' missing data_offsets"))
                    })?;
                if offsets.len() != 2 {
                    return fmt_err(format!("tensor '{name}' data_offsets must have 2 elements"));
                }
                let start_rel = offsets[0]
                    .as_u64()
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or_else(|| {
                        Error::Format(format!("tensor '{name}' invalid start offset"))
                    })?;
                let end_rel = offsets[1]
                    .as_u64()
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or_else(|| Error::Format(format!("tensor '{name}' invalid end offset")))?;

                // SECURITY: Reject inverted or out-of-bounds tensor slices (CWE-125).
                if start_rel > end_rel || end_rel > payload_len {
                    return fmt_err(format!(
                        "tensor '{name}' offsets [{start_rel}..{end_rel}] out of payload bounds ({payload_len})"
                    ));
                }

                let num_elements = shape.iter().try_fold(1usize, |acc, &d| {
                    acc.checked_mul(d)
                        .ok_or_else(|| Error::Format(format!("tensor '{name}' element overflow")))
                })?;
                let elem_bytes = safetensors_dtype_bytes(&dtype)?;
                let expected_bytes = num_elements
                    .checked_mul(elem_bytes)
                    .ok_or_else(|| Error::Format(format!("tensor '{name}' byte size overflow")))?;
                let byte_len = end_rel - start_rel;
                if byte_len != expected_bytes {
                    return fmt_err(format!(
                        "tensor '{name}' byte length {byte_len} != expected {expected_bytes} for {dtype} {shape:?}"
                    ));
                }

                let abs_offset = header_end
                    .checked_add(start_rel)
                    .ok_or_else(|| Error::Format("tensor abs_offset overflow".into()))?;

                let idx = tensors.len();
                if tensor_index.insert(name.clone(), idx).is_some() {
                    return fmt_err(format!("duplicate safetensors name '{name}' across shards"));
                }
                if byte_len > 0 {
                    shard_intervals.push((start_rel, end_rel, name.clone()));
                }
                tensors.push(SafetensorsTensorInfo {
                    name: name.clone(),
                    dtype,
                    shape,
                    shard_idx,
                    abs_offset,
                    byte_len,
                    num_elements,
                });
            }

            // SECURITY: Reject overlapping tensor byte slices within the same safetensors shard (B7, CWE-125).
            shard_intervals.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            for pair in shard_intervals.windows(2) {
                if pair[1].0 < pair[0].1 {
                    return fmt_err(format!(
                        "overlapping safetensors data_offsets between '{}' and '{}'",
                        pair[0].2, pair[1].2
                    ));
                }
            }

            shards.push(mmap);
        }

        let mut model = Self {
            root_path: p.to_path_buf(),
            metadata,
            config_json,
            tokenizer_json,
            tokenizer_config_json,
            tokenizer_model,
            tensors,
            total_file_bytes,
            tensor_index,
            shards,
            dequant: HashMap::new(),
        };
        // NFL-4: present pre-quantised groups as logical FP32 weights (no-op for ordinary checkpoints).
        let plans = crate::prequant::normalize(&mut model)?;
        if !plans.is_empty() {
            let mut index = HashMap::with_capacity(model.tensors.len());
            for (i, t) in model.tensors.iter().enumerate() {
                // SECURITY: a logical name must not shadow a real tensor of the same name (CWE-694).
                if index.insert(t.name.clone(), i).is_some() {
                    return fmt_err(format!(
                        "pre-quantised tensor '{}' collides with another tensor",
                        t.name
                    ));
                }
            }
            model.tensor_index = index;
            model.dequant = plans;
        }
        Ok(model)
    }

    /// NFL-4: the pre-quantised format of the checkpoint (`gptq`, `awq`, `mlx`, `fp8`), if any.
    pub fn prequant_method(&self) -> Option<&'static str> {
        self.dequant
            .values()
            .map(crate::prequant::DequantPlan::method)
            // An ONNX export is full precision; only its matrices are stored transposed.
            .find(|&m| m != "onnx")
    }

    /// Looks up a tensor descriptor by exact name.
    pub fn tensor_info(&self, name: &str) -> Option<&SafetensorsTensorInfo> {
        self.tensor_index.get(name).map(|&i| &self.tensors[i])
    }

    /// The shard files of a `.safetensors` file, a `*.index.json` or a model
    /// directory, in index order (the same resolution `open` uses, including
    /// its `CWE-22` checks on shard names). Used to bind every shard byte to a
    /// content digest.
    pub fn resolve_shards(path: impl AsRef<Path>) -> Result<Vec<PathBuf>> {
        resolve_shard_paths(path.as_ref()).map(|(_, shards)| shards)
    }

    /// Returns a zero-copy raw byte slice for `info` from its mapped shard.
    pub fn tensor_bytes(&self, info: &SafetensorsTensorInfo) -> Result<&[u8]> {
        // SECURITY: a logical (decoded) tensor has no bytes in a shard; refuse rather than return a wrong slice.
        if info.dtype == crate::prequant::DEQUANT_DTYPE {
            return fmt_err(format!(
                "tensor '{}' is decoded from a pre-quantised group and has no raw bytes",
                info.name
            ));
        }
        let shard = self
            .shards
            .get(info.shard_idx)
            .ok_or_else(|| Error::Format("invalid shard index".into()))?;
        let end = info
            .abs_offset
            .checked_add(info.byte_len)
            .ok_or_else(|| Error::Format("tensor end offset overflow".into()))?;
        if end > shard.len() {
            return fmt_err(format!(
                "tensor '{}' slice out of bounds in shard {}",
                info.name, info.shard_idx
            ));
        }
        Ok(&shard[info.abs_offset..end])
    }

    /// Reads and converts the named tensor to FP32.
    pub fn read_tensor_f32(&self, name: &str) -> Result<Vec<f32>> {
        let info = self
            .tensor_info(name)
            .ok_or_else(|| Error::NotFound(format!("safetensors tensor '{name}' not found")))?;
        self.read_tensor_f32_by_info(info)
    }

    /// Reads and converts `info` to FP32 (`F32`, `F16`, `BF16`, `I8`, `U8`, `I16`, `I32`, `F64`).
    pub fn read_tensor_f32_by_info(&self, info: &SafetensorsTensorInfo) -> Result<Vec<f32>> {
        if info.dtype == crate::prequant::DEQUANT_DTYPE {
            let plan = self
                .dequant
                .get(&info.name)
                .ok_or_else(|| Error::NotFound(format!("no decode plan for '{}'", info.name)))?;
            return crate::prequant::dequantize(self, plan);
        }
        let raw = self.tensor_bytes(info)?;
        let n = info.num_elements;
        // The float types are the bulk of every model: all cores, with the length checked (CWE-125).
        let float = match info.dtype.as_str() {
            "F32" => Some(GgmlType::F32),
            "F16" => Some(GgmlType::F16),
            "BF16" => Some(GgmlType::BF16),
            _ => None,
        };
        if let Some(float) = float {
            return crate::par_encode::unpack(float, raw, n);
        }
        let mut out = vec![0.0f32; n];

        match info.dtype.as_str() {
            "I8" => {
                for i in 0..n {
                    out[i] = raw[i] as i8 as f32;
                }
            }
            "U8" => {
                for i in 0..n {
                    out[i] = raw[i] as f32;
                }
            }
            "I16" => {
                for i in 0..n {
                    out[i] = i16::from_le_bytes([raw[i * 2], raw[i * 2 + 1]]) as f32;
                }
            }
            "I32" => {
                for i in 0..n {
                    out[i] = i32::from_le_bytes(raw[i * 4..i * 4 + 4].try_into().unwrap()) as f32;
                }
            }
            "F64" => {
                for i in 0..n {
                    out[i] = f64::from_le_bytes(raw[i * 8..i * 8 + 8].try_into().unwrap()) as f32;
                }
            }
            other => {
                return Err(Error::Unsupported(format!(
                    "unsupported safetensors dtype '{other}' for tensor '{}'",
                    info.name
                )));
            }
        }
        Ok(out)
    }

    /// Extracts an embedded [`NexusTokenizer`] from sibling `tokenizer.json` and `config.json`, if present,
    /// or else from a SentencePiece `tokenizer.model` (MA-20).
    pub fn extract_tokenizer(&self) -> Option<NexusTokenizer> {
        let Some(tok_json) = self.tokenizer_json.as_ref() else {
            // No tokenizer.json: a SentencePiece tokenizer.model is the other public layout.
            return self.tokenizer_model.as_deref().and_then(|b| {
                crate::spm::tokenizer_from_spm(
                    b,
                    self.config_json.as_ref(),
                    self.tokenizer_config_json.as_ref(),
                )
            });
        };
        let model = tok_json.get("model")?;
        let kind = model
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("BPE")
            .to_lowercase();

        // SECURITY: Bound maximum vocabulary token ID to prevent sparse-ID OOM allocation (B6, CWE-400).
        const MAX_TOKENIZER_VOCAB_ID: u32 = 1_048_576;
        let vocab_obj = model.get("vocab")?.as_object()?;
        if vocab_obj.len() > (MAX_TOKENIZER_VOCAB_ID as usize) + 1 {
            return None;
        }
        let mut pairs: Vec<(u32, String)> = Vec::with_capacity(vocab_obj.len());
        let mut max_id = 0u32;
        for (tok, id_val) in vocab_obj {
            if let Some(id) = id_val.as_u64() {
                if let Ok(id32) = u32::try_from(id) {
                    if id32 > MAX_TOKENIZER_VOCAB_ID {
                        return None;
                    }
                    max_id = max_id.max(id32);
                    pairs.push((id32, tok.clone()));
                }
            }
        }
        if pairs.is_empty() {
            return None;
        }
        // `added_tokens` (special tokens such as <|im_start|>) live outside `model.vocab` in tokenizer.json.
        // Dropping them removes chat control tokens and makes the bos id fall outside the vocabulary.
        if let Some(added) = tok_json.get("added_tokens").and_then(|v| v.as_array()) {
            for a in added {
                let (Some(id), Some(content)) = (
                    a.get("id").and_then(|v| v.as_u64()),
                    a.get("content").and_then(|v| v.as_str()),
                ) else {
                    continue;
                };
                // SECURITY: same sparse-id bound as the main vocabulary (CWE-400, B6).
                if let Ok(id32) = u32::try_from(id) {
                    if id32 <= MAX_TOKENIZER_VOCAB_ID {
                        max_id = max_id.max(id32);
                        pairs.push((id32, content.to_string()));
                    }
                }
            }
        }
        let mut vocab = vec![String::new(); (max_id as usize) + 1];
        for (id, tok) in pairs {
            vocab[id as usize] = tok;
        }

        let merges: Vec<String> = model
            .get("merges")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|m| {
                        if let Some(s) = m.as_str() {
                            Some(s.to_string())
                        } else if let Some(pair) = m.as_array() {
                            if pair.len() == 2 {
                                Some(format!("{} {}", pair[0].as_str()?, pair[1].as_str()?))
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        let bos_token_id = self
            .config_json
            .as_ref()
            .and_then(|c| c.get("bos_token_id"))
            .and_then(|v| v.as_u64())
            .map(|v| v as u32);
        let eos_token_id = self
            .config_json
            .as_ref()
            .and_then(|c| c.get("eos_token_id"))
            .and_then(|v| v.as_u64())
            .map(|v| v as u32);
        let unk_token_id = self
            .config_json
            .as_ref()
            .and_then(|c| c.get("unk_token_id"))
            .and_then(|v| v.as_u64())
            .map(|v| v as u32);

        // A SentencePiece word list saved as tokenizer.json is not a GPT-2 one, although both say "BPE" (LTX-E31).
        let sentencepiece = sentencepiece_prefix(tok_json);
        let (kind, merges, scores) = match sentencepiece {
            Some(_) => match piece_scores(&vocab, &merges) {
                Some(scores) => ("llama".to_string(), Vec::new(), scores),
                None => ("llama".to_string(), merges, Vec::new()),
            },
            None => (kind, merges, Vec::new()),
        };

        // Recognise the Qwen2 pre-tokenizer from its regex (single-digit split + optional-prefix letters).
        let pre_tokenizer = {
            let text = tok_json
                .get("pre_tokenizer")
                .map(|v| v.to_string())
                .unwrap_or_default();
            (text.contains("p{N}|") && text.contains("[^\\\\r\\\\n\\\\p{L}\\\\p{N}]?\\\\p{L}+"))
                .then(|| "qwen2".to_string())
        };
        // `add_bos_token` in tokenizer_config.json decides whether the tokenizer prepends BOS; absent means no, but
        // yes for a SentencePiece list (the default of Hugging Face's Llama and Gemma classes, as in `spm.rs`).
        let add_bos = self.tokenizer_config_json.as_ref().map(|c| {
            c.get("add_bos_token")
                .and_then(|v| v.as_bool())
                .unwrap_or(sentencepiece.is_some())
        });

        Some(NexusTokenizer {
            kind,
            pre_tokenizer,
            add_bos,
            add_space_prefix: sentencepiece,
            vocab,
            scores,
            merges,
            bos_token_id,
            eos_token_id,
            unk_token_id,
            stop_sequences: Vec::new(),
            chat_renderer: None,
            // Jinja chat template from tokenizer_config.json (string form only; bounded, stored as data).
            chat_template: self
                .tokenizer_config_json
                .as_ref()
                .and_then(|c| c.get("chat_template"))
                .and_then(|v| v.as_str())
                .filter(|t| t.len() <= 64 * 1024)
                .map(str::to_owned),
            system_prompt: None,
            charsmap_hex: None,
        })
    }
}

/// The mark that stands for a space in SentencePiece word lists.
const SPACE_MARK: &str = "\u{2581}";
/// Longest piece whose splits are looked at (`CWE-400`); the runtime merges no longer ones either.
const MAX_PIECE_BYTES: usize = 256;

/// Whether `tokenizer.json` holds a SentencePiece word list (Llama 2, Mistral, Phi-3, Gemma), and then whether a
/// text gets a space in front.
///
/// The file says so itself: it turns spaces into U+2581 in its normalizer or with a `Metaspace` step, where a GPT-2
/// list has a `ByteLevel` step. The words alone can't tell: Gemma's and Llama 2's lists contain the letter U+0120,
/// which stands for a space in a GPT-2 list, so a guess from the words splits every prompt wrongly.
///
/// # Security
/// Reads parsed JSON only; an unknown layout gives `None`, and the caller keeps its former reading (`CWE-20`).
fn sentencepiece_prefix(tok_json: &serde_json::Value) -> Option<bool> {
    /// The steps of a normalizer or pre-tokenizer: the entries of a `Sequence`, or the one step itself.
    fn steps<'a>(part: Option<&'a serde_json::Value>, list: &str) -> Vec<&'a serde_json::Value> {
        match part {
            Some(p) => match p.get(list).and_then(|v| v.as_array()) {
                Some(steps) => steps.iter().collect(),
                None => vec![p],
            },
            None => Vec::new(),
        }
    }
    let is = |step: &serde_json::Value, kind: &str| {
        step.get("type").and_then(serde_json::Value::as_str) == Some(kind)
    };
    if tok_json.pointer("/model/type").and_then(|v| v.as_str()) != Some("BPE") {
        return None;
    }
    let normal = steps(tok_json.get("normalizer"), "normalizers");
    let split = steps(tok_json.get("pre_tokenizer"), "pretokenizers");
    if split.iter().any(|s| is(s, "ByteLevel")) {
        return None;
    }
    if let Some(step) = split.iter().find(|s| is(s, "Metaspace")) {
        let marked = step
            .get("replacement")
            .is_none_or(|r| r.as_str() == Some(SPACE_MARK));
        let front = match step.get("prepend_scheme").and_then(|v| v.as_str()) {
            Some(scheme) => scheme != "never",
            None => step
                .get("add_prefix_space")
                .is_none_or(|v| v.as_bool() == Some(true)),
        };
        return marked.then_some(front);
    }
    let replaced = normal.iter().any(|s| {
        is(s, "Replace")
            && s.pointer("/pattern/String").and_then(|v| v.as_str()) == Some(" ")
            && s.get("content").and_then(|v| v.as_str()) == Some(SPACE_MARK)
    });
    let front = normal
        .iter()
        .any(|s| is(s, "Prepend") && s.get("prepend").and_then(|v| v.as_str()) == Some(SPACE_MARK));
    replaced.then_some(front)
}

/// The piece scores behind the merge list of a SentencePiece word list: the earlier a piece is merged, the higher
/// its score. The runtime's SentencePiece path needs them, and it stays fast for long texts.
///
/// `None` when the list leaves out a way to build one of its pieces. Then it was not made from SentencePiece scores,
/// and only the list itself says what may be merged.
///
/// # Security
/// Work is linear in the size-capped file times [`MAX_PIECE_BYTES`] (`CWE-400`).
fn piece_scores(vocab: &[String], merges: &[String]) -> Option<Vec<f32>> {
    let pairs: HashMap<(&str, &str), usize> = merges
        .iter()
        .enumerate()
        .filter_map(|(rank, m)| Some((m.split_once(' ')?, rank)))
        .collect();
    let words: std::collections::HashSet<&str> = vocab.iter().map(String::as_str).collect();
    if merges.is_empty() {
        return None;
    }
    // Pieces that nothing merges to (single characters, bytes, control words) come last.
    let last = -(merges.len() as f32);
    vocab
        .iter()
        .map(|word| {
            if word.len() > MAX_PIECE_BYTES {
                return Some(last);
            }
            let mut best: Option<usize> = None;
            let mut left_out = false;
            for (at, _) in word.char_indices().skip(1) {
                let (a, b) = word.split_at(at);
                match pairs.get(&(a, b)) {
                    Some(&rank) => best = Some(best.map_or(rank, |r| r.min(rank))),
                    None => left_out |= words.contains(a) && words.contains(b),
                }
            }
            // A control word such as `<s>` is never merged, so none of its splits is listed: that is fine.
            match best {
                Some(_) if left_out => None,
                Some(rank) => Some(-(rank as f32)),
                None => Some(last),
            }
        })
        .collect()
}

fn safetensors_dtype_bytes(dtype: &str) -> Result<usize> {
    match dtype {
        "BOOL" | "U8" | "I8" | "F8_E5M2" | "F8_E4M3" => Ok(1),
        "I16" | "U16" | "F16" | "BF16" => Ok(2),
        "I32" | "U32" | "F32" => Ok(4),
        "I64" | "U64" | "F64" => Ok(8),
        other => Err(Error::Unsupported(format!(
            "unsupported safetensors dtype '{other}'"
        ))),
    }
}

fn read_optional_json(path: &Path) -> Result<Option<serde_json::Value>> {
    if !path.is_file() {
        return Ok(None);
    }
    let meta = fs::metadata(path)?;
    // SECURITY: Cap sidecar JSON size to prevent memory exhaustion (CWE-400).
    if meta.len() > MAX_SIDECAR_JSON_BYTES {
        return fmt_err(format!(
            "JSON file '{}' exceeds safety limit ({} bytes)",
            path.display(),
            MAX_SIDECAR_JSON_BYTES
        ));
    }
    let content = fs::read_to_string(path)?;
    let val: serde_json::Value = serde_json::from_str(&content)?;
    Ok(Some(val))
}

/// Validates a shard filename from `model.safetensors.index.json` against path traversal (`CWE-22`).
fn validate_shard_filename(name: &str) -> Result<()> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.starts_with('.')
    {
        return Err(Error::Security(format!(
            "unsafe safetensors shard filename rejected (CWE-22): '{name}'"
        )));
    }
    Ok(())
}

fn parse_sharded_index(index_path: &Path, base_dir: &Path) -> Result<Vec<PathBuf>> {
    let val = read_optional_json(index_path)?.ok_or_else(|| {
        Error::NotFound(format!("index file '{}' not found", index_path.display()))
    })?;
    let weight_map = val
        .get("weight_map")
        .and_then(|v| v.as_object())
        .ok_or_else(|| Error::Format("safetensors index missing weight_map object".into()))?;

    let mut unique_shards = BTreeSet::new();
    for (_tensor_name, shard_val) in weight_map {
        let shard_name = shard_val
            .as_str()
            .ok_or_else(|| Error::Format("weight_map entry must be a filename string".into()))?;
        // SECURITY: Prevent directory traversal via untrusted index JSON (CWE-22).
        validate_shard_filename(shard_name)?;
        unique_shards.insert(shard_name.to_string());
    }
    if unique_shards.is_empty() {
        return fmt_err("safetensors index weight_map is empty");
    }
    let mut paths = Vec::with_capacity(unique_shards.len());
    for s in unique_shards {
        let p = base_dir.join(&s);
        if !p.is_file() {
            return Err(Error::NotFound(format!(
                "shard file '{}' referenced by index not found",
                p.display()
            )));
        }
        paths.push(p);
    }
    Ok(paths)
}

/// True for a `.onnx` file name (any case).
pub(crate) fn is_onnx(path: &Path) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("onnx"))
}

/// The full-precision export of a model folder: `model.onnx`, or `onnx/model.onnx` as Hugging Face repositories keep it.
pub(crate) fn onnx_in_folder(dir: &Path) -> Option<PathBuf> {
    [dir.join("model.onnx"), dir.join("onnx/model.onnx")]
        .into_iter()
        .find(|p| p.is_file())
}

fn map_readonly(path: &Path) -> Result<Mmap> {
    let file = File::open(path)?;
    // SAFETY: Read-only memory map of an immutable weight file.
    Ok(unsafe { Mmap::map(&file)? })
}

/// NFL-7: the `.onnx` file and the external data files it names, in shard order.
fn onnx_files(path: &Path) -> Result<Vec<PathBuf>> {
    let tensors = crate::onnx_weights::read_onnx(&map_readonly(path)?)?;
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut files = vec![path.to_path_buf()];
    for name in crate::onnx_weights::external_files(&tensors) {
        let p = dir.join(&name);
        // SECURITY: a link could lead out of the model's folder (CWE-59). Hugging Face caches link every file of a
        // snapshot, the `.onnx` file included, so a link is only accepted beside a linked `.onnx` file.
        let linked = |p: &Path| fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink());
        if !p.is_file() || (linked(&p) && !linked(path)) {
            return Err(Error::NotFound(format!(
                "the ONNX model needs its data file '{name}' beside it"
            )));
        }
        files.push(p);
    }
    Ok(files)
}

type OnnxParts = (
    Vec<SafetensorsTensorInfo>,
    Vec<Mmap>,
    HashMap<String, crate::prequant::DequantPlan>,
);

/// NFL-7: maps `files` ([`onnx_files`] order) and describes their weights like safetensors tensors. Matrices the
/// exporter transposed become logical tensors that are turned back when they are read.
///
/// # Security
/// Every range is checked against its mapped file before a descriptor is made (CWE-125, CWE-190).
fn open_onnx(files: &[PathBuf]) -> Result<OnnxParts> {
    use crate::onnx_weights::Bytes;
    let shards = files
        .iter()
        .map(|p| map_readonly(p))
        .collect::<Result<Vec<_>>>()?;
    let mut plans = HashMap::new();
    let mut infos = Vec::new();
    for t in crate::onnx_weights::read_onnx(&shards[0])? {
        let num_elements: usize = t.shape.iter().product();
        let byte_len = num_elements * safetensors_dtype_bytes(t.dtype)?;
        let (shard_idx, abs_offset) = match t.bytes {
            Bytes::Inside(r) => (0, r.start),
            Bytes::External(name, offset, _) => {
                let i = files
                    .iter()
                    .position(|p| p.file_name().is_some_and(|f| f == name.as_str()))
                    .ok_or_else(|| Error::Format("ONNX data file is not mapped".into()))?;
                (i, offset)
            }
        };
        if abs_offset
            .checked_add(byte_len)
            .is_none_or(|end| end > shards[shard_idx].len())
        {
            return fmt_err(format!("ONNX tensor '{}' lies outside its file", t.name));
        }
        let stored = SafetensorsTensorInfo {
            name: t.name,
            dtype: t.dtype.to_string(),
            shape: t.shape,
            shard_idx,
            abs_offset,
            byte_len,
            num_elements,
        };
        if t.transposed {
            infos.push(SafetensorsTensorInfo {
                dtype: crate::prequant::DEQUANT_DTYPE.to_string(),
                shape: vec![stored.shape[1], stored.shape[0]],
                ..stored.clone()
            });
            plans.insert(
                stored.name.clone(),
                crate::prequant::DequantPlan::Transposed { stored },
            );
        } else {
            infos.push(stored);
        }
    }
    Ok((infos, shards, plans))
}

fn resolve_shard_paths(path: &Path) -> Result<(PathBuf, Vec<PathBuf>)> {
    if path.is_file() {
        let base_dir = path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if fname.ends_with(".index.json") {
            let shards = parse_sharded_index(path, &base_dir)?;
            Ok((base_dir, shards))
        } else if is_onnx(path) {
            // Many repositories keep the export in `onnx/` and the config files one folder up.
            let beside = base_dir.join("config.json").is_file();
            let up = base_dir
                .parent()
                .filter(|p| p.join("config.json").is_file());
            let config_dir = match up {
                Some(p) if !beside && base_dir.ends_with("onnx") => p.to_path_buf(),
                _ => base_dir,
            };
            Ok((config_dir, onnx_files(path)?))
        } else {
            Ok((base_dir, vec![path.to_path_buf()]))
        }
    } else if path.is_dir() {
        let index_path = path.join("model.safetensors.index.json");
        if index_path.is_file() {
            let shards = parse_sharded_index(&index_path, path)?;
            return Ok((path.to_path_buf(), shards));
        }
        let single_path = path.join("model.safetensors");
        if single_path.is_file() {
            return Ok((path.to_path_buf(), vec![single_path]));
        }
        // Fallback: look for any `.safetensors` files directly in this directory.
        let mut found = Vec::new();
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let ep = entry.path();
            if ep.is_file() && ep.extension().and_then(|e| e.to_str()) == Some("safetensors") {
                found.push(ep);
            }
        }
        found.sort();
        if found.is_empty() {
            if let Some(onnx) = onnx_in_folder(path) {
                return Ok((path.to_path_buf(), onnx_files(&onnx)?));
            }
        }
        if found.is_empty() {
            return Err(Error::NotFound(format!(
                "no .safetensors files found in '{}'",
                path.display()
            )));
        }
        Ok((path.to_path_buf(), found))
    } else {
        Err(Error::NotFound(format!(
            "safetensors path '{}' does not exist",
            path.display()
        )))
    }
}
