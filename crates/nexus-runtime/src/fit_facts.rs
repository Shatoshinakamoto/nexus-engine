// =============================================================================
// fit_facts.rs — header-only model facts for fit prediction (RTM-1..3, shared by nexus-fit and the server)
// =============================================================================
//
// Purpose: from a GGUF file's header and tensor table only (tensor data is never read), derive what the model
//          needs on this engine: resident bytes, weight bytes streamed per token and KV bytes per token, plus a
//          memory-fit verdict. Moved out of `bin/nexus-fit.rs` on 2026-12-08 so the read-only HTTP route
//          (`GET /v1/nexus/fit`, `fit_route_http.rs`) uses the exact numbers the CLI and the RTM-2 check use
//          (header facts equal the engine's own on 9/9 files, run 2026-12-07_224417Z_runtime-fitfacts_a53e1e7).
//
// Inputs: an untrusted model file path chosen by the caller (the server passes only listed, contained paths).
// Outputs: `ModelFacts` and `FitVerdict`; errors name the file's base name only (CWE-209).
// Security controls: bounded, byte-budgeted `nexus_detect::gguf` reader (CWE-125, CWE-190, CWE-400); checked or
//          saturating arithmetic; read-only open; no path is built from file content (CWE-22).
// Dependencies: `nexus_detect` (header reader) and `nexus_ollama` (the loader's in-place rule), both workspace crates.
//          Removal: move the items back into bin/nexus-fit.rs.
// =============================================================================

use nexus_detect::acquire::Limits;
use nexus_detect::gguf::{read_gguf_header, read_gguf_tensors, GgufHeader, GgufMeta, GgufTensor};
use nexus_ollama::{CopyPlan, NativeWeights, QuantPolicy};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::path::Path;

/// Bytes per block and elements per block for GGML tensor types, as stored on disk.
/// Source: ggml `ggml-common.h` block structs (MIT), mirrored by
/// `crates/nexus-detect/src/gguf.rs::ggml_type_name`. `None` = unknown type, sized
/// from tensor offsets instead.
pub fn ggml_block(t: u32) -> Option<(u64, u64)> {
    Some(match t {
        0 => (4, 1),      // F32
        1 => (2, 1),      // F16
        2 => (18, 32),    // Q4_0
        3 => (20, 32),    // Q4_1
        6 => (22, 32),    // Q5_0
        7 => (24, 32),    // Q5_1
        8 => (34, 32),    // Q8_0
        9 => (36, 32),    // Q8_1
        10 => (84, 256),  // Q2_K
        11 => (110, 256), // Q3_K
        12 => (144, 256), // Q4_K
        13 => (176, 256), // Q5_K
        14 => (210, 256), // Q6_K
        15 => (292, 256), // Q8_K
        16 => (66, 256),  // IQ2_XXS
        17 => (74, 256),  // IQ2_XS
        18 => (98, 256),  // IQ3_XXS
        19 => (50, 256),  // IQ1_S
        20 => (18, 32),   // IQ4_NL
        21 => (110, 256), // IQ3_S
        22 => (82, 256),  // IQ2_S
        23 => (136, 256), // IQ4_XS
        24 => (1, 1),     // I8
        25 => (2, 1),     // I16
        26 => (4, 1),     // I32
        27 => (8, 1),     // I64
        28 => (8, 1),     // F64
        29 => (56, 256),  // IQ1_M
        30 => (2, 1),     // BF16
        34 => (54, 256),  // TQ1_0
        35 => (66, 256),  // TQ2_0
        _ => return None,
    })
}

/// Which execution engine's in-memory layout to model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeLayout {
    /// The NEXUS native engine on this computer: the types the direct loader keeps in place count as stored
    /// (`nexus_ollama::native_weights`, the loader's own rule with its two switches, the CPU check and the memory
    /// limit), every other type counts as the Q8_0 copy made at load. KV cache is f32 (`KvLayerCache`).
    Nexus,
    /// A runtime that executes every GGUF type as stored. KV assumed f16.
    AsStored,
}

/// Per-model facts derived from the header. All sizes in bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelFacts {
    pub name: String,
    pub arch: String,
    pub params: u64,
    pub file_tensor_bytes: u64,
    /// Bytes resident in RAM for the chosen layout.
    pub resident_bytes: u64,
    /// Weight bytes streamed per generated token (embedding = one row; routed experts
    /// scaled by used/total).
    pub active_bytes_per_token: u64,
    /// KV bytes appended per token of context (all attention layers, K and V).
    pub kv_bytes_per_token: u64,
    pub moe: Option<(u64, u64)>,
    /// Stored tensor bytes per GGML type name (RTM-4 model card).
    pub dtype_bytes: std::collections::BTreeMap<String, u64>,
}

/// Returns a metadata value as u64 when it is an unsigned or non-negative integer.
pub fn meta_u64(h: &GgufHeader, key: &str) -> Option<u64> {
    match h.metadata.get(key)? {
        GgufMeta::Uint(v) => Some(*v),
        GgufMeta::Int(v) if *v >= 0 => Some(*v as u64),
        _ => None,
    }
}

/// Returns a metadata string value.
pub fn meta_str(h: &GgufHeader, key: &str) -> Option<String> {
    match h.metadata.get(key)? {
        GgufMeta::Str { text, .. } => Some(text.clone()),
        _ => None,
    }
}

/// Element count of a tensor. SECURITY: checked product (CWE-190); the reader already
/// refused overflowing shapes, this is defence in depth.
pub fn elems(t: &GgufTensor) -> u64 {
    t.shape
        .iter()
        .try_fold(1u64, |a, d| a.checked_mul(*d))
        .unwrap_or(u64::MAX)
}

/// On-disk bytes of a tensor from its type, or `None` for unknown types.
pub fn stored_bytes(t: &GgufTensor) -> Option<u64> {
    let (bb, be) = ggml_block(t.ggml_type)?;
    let n = elems(t);
    Some(n.div_ceil(be).saturating_mul(bb))
}

/// Bytes the tensor occupies in RAM under `layout`; `native` holds the types the loader keeps in place for this file.
fn resident_bytes(
    t: &GgufTensor,
    stored: u64,
    layout: RuntimeLayout,
    native: NativeWeights,
) -> u64 {
    match layout {
        RuntimeLayout::AsStored => stored,
        // Views into the file map.
        RuntimeLayout::Nexus if native.keeps_type_id(t.ggml_type) => stored,
        // Everything else is transcoded to Q8_0: 34 bytes per 32 weights.
        RuntimeLayout::Nexus => elems(t).div_ceil(32).saturating_mul(34),
    }
}

/// Reads the header and tensor table of one GGUF file and derives [`ModelFacts`].
///
/// # Errors
/// A display-safe message naming only the file's base name (CWE-209).
pub fn model_facts(path: &Path, layout: RuntimeLayout) -> Result<ModelFacts, String> {
    // RTM-2 (2026-12-12): one entry point for every format the engine loads. The format is decided by content
    // (GGUF magic, `.nexus` header) or by the safetensors layout, never by trusting a name alone.
    if path.is_dir() || is_safetensors_name(path) {
        return safetensors_facts(path, layout);
    }
    let mut magic = [0u8; 4];
    let is_gguf = File::open(path)
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut magic))
        .is_ok()
        && &magic == b"GGUF";
    if is_gguf {
        return gguf_facts(path, layout);
    }
    if is_nxm_v2(path) {
        return nxm_card_facts(path);
    }
    nexus_facts(path)
}

/// PRC-39b: facts of a `.nxm` v2 file from the `.nexus` manifest it embeds.
fn nxm_manifest_facts(path: &Path, label: String) -> Result<ModelFacts, String> {
    let c = nexus_ollama::UniversalContainer::open(path)
        .map_err(|_| format!("{label}: unreadable .nxm"))?;
    let m = c
        .nexus_manifest()
        .ok_or_else(|| format!("{label}: .nxm without a fit card or a .nexus payload"))?;
    Ok(manifest_facts(label, m))
}

/// True when the content says `.nxm` v2 and SEG 0 carries a `fit_card` key (read-only, SEG 0 only).
fn nxm_has_card(path: &Path) -> bool {
    nexus_ollama::compile_nxm_v2::read_nxm_v2_seg0_json(path)
        .ok()
        .and_then(|j| serde_json::from_str::<serde_json::Value>(&j).ok())
        .is_some_and(|v| v.get("fit_card").is_some())
}

/// True when the file starts with the `.nxm` v2 magic (content test, CWE-436).
fn is_nxm_v2(path: &Path) -> bool {
    let mut magic = [0u8; 8];
    File::open(path)
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut magic))
        .is_ok()
        && magic == nexus_ollama::NXM_V2_MAGIC
}

/// Facts of a `.nxm` v2 file from its embedded model card (RTM-4), else from its embedded `.nexus` manifest
/// (PRC-39b). A card that fails validation or its signature is an error (fail closed, it signals tampering); a `.nxm`
/// with neither a card nor a `.nexus` payload is an error too, so callers fall back to the file size.
///
/// # Security
/// The card is validated and, when signed, verified by `fit_card::nxm_model_card`; the facts only feed an
/// advisory fit verdict (no allocation is sized from them).
fn nxm_card_facts(path: &Path) -> Result<ModelFacts, String> {
    let label = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let card = match crate::fit_card::nxm_model_card(path) {
        Ok(Some((c, _))) => c,
        // PRC-39b: no card, so read the `.nexus` payload a compiled `.nxm` carries (SEG 2 or SEG 6). The universal
        // opener checks the segment bounds and the Merkle root before the manifest is used (CWE-125, NIST SI-7).
        Ok(None) => return nxm_manifest_facts(path, label),
        Err(e) => return Err(format!("{label}: {e}")),
    };
    let crate::fit_card::CardBody::Model(m) = card.card else {
        return Err(format!("{label}: card-not-model"));
    };
    Ok(ModelFacts {
        name: label,
        arch: m.architecture,
        params: m.params,
        file_tensor_bytes: m
            .dtype_bytes
            .values()
            .fold(0u64, |a, b| a.saturating_add(*b)),
        resident_bytes: m.resident_bytes,
        active_bytes_per_token: m.active_bytes_per_token,
        kv_bytes_per_token: m.kv_bytes_per_token,
        moe: m.moe_experts,
        dtype_bytes: m.dtype_bytes,
    })
}

/// Names the reader [`model_facts`] uses for `path`: `gguf-header`, `safetensors-header`, `nxm-card`,
/// `nxm-manifest` or `nexus-manifest`.
///
/// Same content test as `model_facts` (directory or safetensors name, then the GGUF magic), so the label always
/// matches the numbers. Read-only, at most 4 bytes read.
pub fn facts_basis(path: &Path) -> &'static str {
    if path.is_dir() || is_safetensors_name(path) {
        return "safetensors-header";
    }
    let mut magic = [0u8; 4];
    let is_gguf = File::open(path)
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut magic))
        .is_ok()
        && &magic == b"GGUF";
    if is_gguf {
        "gguf-header"
    } else if is_nxm_v2(path) {
        if nxm_has_card(path) {
            "nxm-card"
        } else {
            "nxm-manifest"
        }
    } else {
        "nexus-manifest"
    }
}

fn is_safetensors_name(path: &Path) -> bool {
    let n = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    n.ends_with(".safetensors") || n.ends_with(".safetensors.index.json")
}

/// Facts of a GGUF file (header and tensor table only).
fn gguf_facts(path: &Path, layout: RuntimeLayout) -> Result<ModelFacts, String> {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let fail = |what: &str| format!("{name}: {what}");
    // SECURITY: read-only open of an operator-chosen path (CWE-22: no path built from content).
    let mut f = File::open(path).map_err(|_| fail("cannot open"))?;
    let len = f.metadata().map_err(|_| fail("cannot stat"))?.len();
    let limits = Limits::default();
    // SECURITY: bounded, byte-budgeted parsers; tensor data is never read (CWE-125, CWE-400).
    let h = read_gguf_header(&mut f, len, &limits).map_err(|_| fail("not a readable GGUF file"))?;
    let tensors =
        read_gguf_tensors(&mut f, len, &h, &limits).map_err(|_| fail("bad GGUF tensor table"))?;
    // NTI-102 (2026-12-12): a split set (`<stem>-00001-of-0000N.gguf`) is counted whole. Shards 2..N carry only
    // tensors and `split.*` keys, so the model's metadata always comes from shard 1 (`h`).
    let mut shards: Vec<Vec<GgufTensor>> = vec![tensors];
    shards.extend(split_siblings(path, &h, &limits).map_err(|e| fail(&e))?);
    let arch = meta_str(&h, "general.architecture").unwrap_or_else(|| "unknown".into());
    let n_expert = meta_u64(&h, &format!("{arch}.expert_count")).unwrap_or(0);
    let n_used = meta_u64(&h, &format!("{arch}.expert_used_count")).unwrap_or(0);
    let moe = (n_expert > 1 && n_used > 0).then_some((n_used, n_expert));
    // Multi-token-prediction ("nextn") layers sit after the main stack (Qwen3.5, GLM-4.5,
    // DeepSeek-V3). The engine neither loads nor runs them, so they count toward the file
    // only. SECURITY: checked subtraction; absent keys mean none (CWE-190).
    let blocks = meta_u64(&h, &format!("{arch}.block_count")).unwrap_or(0);
    let nextn = meta_u64(&h, &format!("{arch}.nextn_predict_layers")).unwrap_or(0);
    let first_nextn = blocks.checked_sub(nextn).filter(|_| nextn > 0);
    let is_nextn = |name: &str| -> bool {
        let Some(first) = first_nextn else {
            return false;
        };
        name.strip_prefix("blk.")
            .and_then(|r| r.split('.').next())
            .and_then(|n| n.parse::<u64>().ok())
            .is_some_and(|n| n >= first)
    };
    let kv_elem: u64 = match layout {
        RuntimeLayout::Nexus => 4,
        RuntimeLayout::AsStored => 2,
    };

    // Query width for fused QKV tensors: head_count * head_dim (key_length when given,
    // else embedding_length / head_count). SECURITY: checked arithmetic (CWE-190).
    let heads = meta_u64(&h, &format!("{arch}.attention.head_count"));
    let embd = meta_u64(&h, &format!("{arch}.embedding_length"));
    let head_dim =
        meta_u64(&h, &format!("{arch}.attention.key_length")).or_else(|| match (embd, heads) {
            (Some(e), Some(n)) if n > 0 => Some(e / n),
            _ => None,
        });
    let q_width = heads.zip(head_dim).and_then(|(n, d)| n.checked_mul(d));

    // The output head may sit in a later shard than the embedding, so look across the whole set.
    let has_output = shards.iter().flatten().any(|t| t.name == "output.weight");
    // The loader's own decision over the same tensors, so the prediction and the load cannot disagree.
    let native = NativeWeights::for_file(
        shards.iter().flatten().map(|t| (t.ggml_type, elems(t))),
        Some(CopyPlan::here(QuantPolicy::Q8_0, None)),
    );

    let (mut params, mut file_b, mut res_b, mut active_b, mut kv_b) =
        (0u64, 0u64, 0u64, 0u64, 0u64);
    let mut dtype_bytes = std::collections::BTreeMap::<String, u64>::new();
    for tensors in &shards {
        // Unknown types: size from the gap to the next tensor offset within the same shard (offsets are sorted by the
        // writer; we sort to be safe). The last tensor of a shard gets 0 for an unknown type.
        let mut by_off: Vec<&GgufTensor> = tensors.iter().collect();
        by_off.sort_by_key(|t| t.offset);
        for (i, t) in by_off.iter().enumerate() {
            let stored = stored_bytes(t).unwrap_or_else(|| {
                let next = by_off.get(i + 1).map(|n| n.offset).unwrap_or(t.offset);
                next.saturating_sub(t.offset)
            });
            let res = resident_bytes(t, stored, layout, native);
            let n = elems(t);
            params = params.saturating_add(n);
            file_b = file_b.saturating_add(stored);
            let e = dtype_bytes
                .entry(nexus_detect::gguf::ggml_type_name(t.ggml_type))
                .or_insert(0);
            *e = e.saturating_add(stored);
            if is_nextn(&t.name) {
                continue;
            }
            res_b = res_b.saturating_add(res);
            // Bytes streamed for one decoded token.
            let active = if t.name == "token_embd.weight" {
                // One embedding row is gathered per token; when the output head is tied to the
                // embedding, the whole matrix is also read by the final projection.
                // `nexus_detect` reports shapes outermost first: [rows, n_embd].
                let rows = t.shape.first().copied().unwrap_or(1).max(1);
                let row = res / rows;
                if has_output {
                    row
                } else {
                    res.saturating_add(row)
                }
            } else if t.name.contains("_exps") {
                // Routed experts: only `used / total` of them are read per token on average.
                match moe {
                    Some((u, e)) => ((res as u128 * u as u128) / e as u128) as u64,
                    None => res,
                }
            } else {
                res
            };
            active_b = active_b.saturating_add(active);
            // KV: K and V projections' output width per attention layer.
            if t.name.ends_with("attn_k.weight") || t.name.ends_with("attn_v.weight") {
                // Shapes are outermost first ([out, in]); the out dim is the per-token KV width.
                let out = t.shape.first().copied().unwrap_or(0);
                kv_b = kv_b.saturating_add(out.saturating_mul(kv_elem));
            } else if t.name.ends_with("attn_qkv.weight") {
                // Fused Q|K|V (Phi-3/4 and others): KV width = fused out - query width, where the
                // query width is head_count * head_dim from the metadata.
                let out = t.shape.first().copied().unwrap_or(0);
                let q = q_width.unwrap_or(out);
                kv_b = kv_b.saturating_add(out.saturating_sub(q).saturating_mul(kv_elem));
            }
        }
    }
    Ok(ModelFacts {
        name,
        arch,
        params,
        file_tensor_bytes: file_b,
        resident_bytes: res_b,
        active_bytes_per_token: active_b,
        kv_bytes_per_token: kv_b,
        moe,
        dtype_bytes,
    })
}

/// Tensor tables of shards 2..N when `path` is shard 1 of a split GGUF set; empty for a single file or a later shard.
///
/// `first` is shard 1's header. Every shard must exist next to shard 1, declare the same `split.count` and its own
/// `split.no`, exactly as the loader (`nexus_ollama::big_model::ShardSet::open`) requires, so the fit counts what
/// a load would open.
///
/// # Errors
/// A display-safe reason (no path): too many shards, a missing or foreign shard, a mismatched split key, or an
/// unreadable header.
///
/// # Security
/// Sibling names are built only from shard 1's own parsed name and an index, never from file content (CWE-22);
/// each sibling must resolve to a regular file in the same folder as shard 1 after following links (CWE-59); the
/// shard count is capped by the loader's `MAX_SHARDS` and every header is read with the bounded parsers (CWE-400).
fn split_siblings(
    path: &Path,
    first: &GgufHeader,
    limits: &Limits,
) -> Result<Vec<Vec<GgufTensor>>, String> {
    let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
        return Ok(Vec::new());
    };
    let Some((stem, idx, total)) = nexus_ollama::big_model::parse_split_name(fname) else {
        return Ok(Vec::new());
    };
    if idx != 1 || total < 2 {
        return Ok(Vec::new());
    }
    // SECURITY: shard count capped before any file is opened (CWE-400).
    if total > nexus_ollama::big_model::MAX_SHARDS {
        return Err("split set declares too many shards".into());
    }
    if meta_u64(first, "split.count") != Some(total as u64)
        || meta_u64(first, "split.no") != Some(0)
    {
        return Err("shard 1 split keys do not match its name".into());
    }
    // A bare file name has the empty path as its parent, which means the current folder.
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canon_dir =
        std::fs::canonicalize(dir).map_err(|_| "cannot resolve the model folder".to_string())?;
    let mut out = Vec::with_capacity(total - 1);
    for i in 2..=total {
        let p = dir.join(format!("{stem}-{i:05}-of-{total:05}.gguf"));
        // SECURITY: a shard linked from another folder is refused, as the desktop listing does (CWE-59, CWE-22).
        let canon =
            std::fs::canonicalize(&p).map_err(|_| format!("shard {i} of {total} missing"))?;
        if canon.parent() != Some(canon_dir.as_path()) {
            return Err(format!("shard {i} of {total} is outside the model folder"));
        }
        let mut f = File::open(&canon).map_err(|_| format!("cannot open shard {i}"))?;
        let meta = f.metadata().map_err(|_| format!("cannot stat shard {i}"))?;
        if !meta.is_file() {
            return Err(format!("shard {i} of {total} is not a file"));
        }
        let len = meta.len();
        let h = read_gguf_header(&mut f, len, limits)
            .map_err(|_| format!("shard {i} is not a readable GGUF file"))?;
        if meta_u64(&h, "split.count") != Some(total as u64)
            || meta_u64(&h, "split.no") != Some(i as u64 - 1)
        {
            return Err(format!("shard {i} split keys do not match its name"));
        }
        let t = read_gguf_tensors(&mut f, len, &h, limits)
            .map_err(|_| format!("shard {i} has a bad tensor table"))?;
        out.push(t);
    }
    Ok(out)
}

/// True for tensor names of the token embedding in either naming style.
fn is_embedding(name: &str) -> bool {
    name == "token_embd.weight" || name.ends_with("embed_tokens.weight")
}

/// True for the output head in either naming style.
fn is_output_head(name: &str) -> bool {
    name == "output.weight" || name == "lm_head.weight"
}

/// True for routed expert tensors (GGUF `_exps`, Hugging Face `.experts.<n>.`).
fn is_routed_expert(name: &str) -> bool {
    name.contains("_exps") || (name.contains(".experts.") && !name.contains("shared"))
}

/// Shared per-tensor accumulation for the non-GGUF formats: `(name, rows, stored, resident, elems)`.
fn accumulate(
    rows_in: &[(String, u64, u64, u64, u64)],
    moe: Option<(u64, u64)>,
) -> (u64, u64, u64, u64) {
    let has_output = rows_in.iter().any(|r| is_output_head(&r.0));
    let (mut params, mut file_b, mut res_b, mut active_b) = (0u64, 0u64, 0u64, 0u64);
    for (name, rows, stored, res, n) in rows_in {
        params = params.saturating_add(*n);
        file_b = file_b.saturating_add(*stored);
        res_b = res_b.saturating_add(*res);
        let active = if is_embedding(name) {
            let row = res / (*rows).max(1);
            if has_output {
                row
            } else {
                res.saturating_add(row)
            }
        } else if is_routed_expert(name) {
            match moe {
                Some((u, e)) => ((*res as u128 * u as u128) / e as u128) as u64,
                None => *res,
            }
        } else {
            *res
        };
        active_b = active_b.saturating_add(active);
    }
    (params, file_b, res_b, active_b)
}

/// Largest `config.json` read (bytes). SECURITY: bounded read (CWE-400).
const MAX_CONFIG_BYTES: u64 = 1 << 20;
/// Most safetensors shards read for one model (CWE-400).
const MAX_SHARDS: usize = 512;

/// Facts of a Hugging Face safetensors checkpoint: one `.safetensors` file, a `*.safetensors.index.json`, or a
/// folder holding shards and `config.json`. Header-only (tensor data is never read).
///
/// Resident bytes follow the direct loader (NFL-1): F16 and 4-byte-aligned F32 run in place; everything else
/// (BF16, misaligned F32, ...) is transcoded like `compiler::encode_tensor` under the default Q8_0 policy: Q8_0
/// (34 bytes per 32 values) for matrices whose rows split into 32-value blocks, F32 for norms, biases and 1-D
/// tensors, else F16. KV bytes come from `config.json` (attention layers x 2 x KV heads x head dim).
///
/// Security: bounded, strict `nexus_detect::safetensors` reader per shard (CWE-125, CWE-400); shards are only
/// taken from the model's own folder, never from paths inside the index (CWE-22); `config.json` size-capped.
fn safetensors_facts(path: &Path, layout: RuntimeLayout) -> Result<ModelFacts, String> {
    let label = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let fail = |what: &str| format!("{label}: {what}");
    let dir = if path.is_dir() {
        path.to_path_buf()
    } else {
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    };
    let shards: Vec<std::path::PathBuf> =
        if path.is_file() && label.to_ascii_lowercase().ends_with(".safetensors") {
            vec![path.to_path_buf()]
        } else {
            // Folder or index: every `*.safetensors` file directly inside the model folder (sorted).
            let mut v: Vec<_> = std::fs::read_dir(&dir)
                .map_err(|_| fail("cannot list the model folder"))?
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file() && p.extension().is_some_and(|x| x == "safetensors"))
                .take(MAX_SHARDS + 1)
                .collect();
            if v.len() > MAX_SHARDS {
                return Err(fail("too many shards"));
            }
            v.sort();
            v
        };
    if shards.is_empty() {
        return Err(fail("no .safetensors files"));
    }
    let cfg: serde_json::Value = {
        let p = dir.join("config.json");
        match std::fs::metadata(&p) {
            Ok(m) if m.is_file() && m.len() <= MAX_CONFIG_BYTES => std::fs::read(&p)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or(serde_json::Value::Null),
            _ => serde_json::Value::Null,
        }
    };
    // Multimodal configs nest the text model.
    let text = cfg
        .get("text_config")
        .filter(|v| v.is_object())
        .unwrap_or(&cfg);
    let num = |k: &str| text.get(k).and_then(serde_json::Value::as_u64);
    let arch = cfg
        .get("model_type")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown")
        .chars()
        .take(64)
        .collect::<String>();
    let n_expert = num("num_local_experts")
        .or_else(|| num("num_experts"))
        .or_else(|| num("n_routed_experts"))
        .unwrap_or(0);
    let n_used = num("num_experts_per_tok").unwrap_or(0);
    let moe = (n_expert > 1 && n_used > 0).then_some((n_used, n_expert));
    let kv_elem: u64 = match layout {
        RuntimeLayout::Nexus => 4,
        RuntimeLayout::AsStored => 2,
    };
    let heads = num("num_attention_heads");
    let kv_heads = num("num_key_value_heads").or(heads);
    let head_dim = num("head_dim").or_else(|| match (num("hidden_size"), heads) {
        (Some(h), Some(n)) if n > 0 => Some(h / n),
        _ => None,
    });
    // Hybrid models list their layer kinds; only attention layers keep a KV cache.
    let attn_layers = match text
        .get("layer_types")
        .and_then(serde_json::Value::as_array)
    {
        Some(kinds) => kinds
            .iter()
            .filter(|k| k.as_str().is_some_and(|s| s.contains("attention")))
            .count() as u64,
        None => num("num_hidden_layers").unwrap_or(0),
    };
    let kv_b = attn_layers
        .saturating_mul(2)
        .saturating_mul(kv_heads.unwrap_or(0))
        .saturating_mul(head_dim.unwrap_or(0))
        .saturating_mul(kv_elem);
    let limits = Limits::default();
    let mut headers = Vec::with_capacity(shards.len());
    for shard in &shards {
        let mut f = File::open(shard).map_err(|_| fail("cannot open a shard"))?;
        let len = f.metadata().map_err(|_| fail("cannot stat a shard"))?.len();
        let h = nexus_detect::safetensors::read_safetensors_header(&mut f, len, &limits)
            .map_err(|_| fail("not a readable safetensors file"))?;
        headers.push(h);
    }
    // NFL-3: the loader's own decision over the same tensors, so the prediction and the load cannot disagree.
    let described: Vec<(String, String, Vec<usize>)> = headers
        .iter()
        .flat_map(|h| &h.tensors)
        .filter(|t| !nexus_ollama::arch::is_multimodal_tower_tensor(&t.name))
        .map(|t| {
            let shape = t
                .shape
                .iter()
                .map(|&d| usize::try_from(d).unwrap_or(usize::MAX))
                .collect();
            let name = nexus_ollama::canonicalize_tensor_name(&t.name).0;
            (t.dtype.to_ascii_uppercase(), name, shape)
        })
        .collect();
    let native = NativeWeights::for_safetensors(
        described
            .iter()
            .map(|(d, n, s)| (d.as_str(), n.as_str(), s.as_slice())),
        Some(CopyPlan::here(QuantPolicy::Q8_0, None)),
    );
    let mut described = described.iter();
    let mut rows = Vec::new();
    let mut dtype_bytes = std::collections::BTreeMap::<String, u64>::new();
    for h in &headers {
        // Absolute start of the data buffer: the loader maps the file page-aligned, so an F32 tensor runs in place
        // only when its absolute offset is a multiple of 4 (else it is transcoded, `direct.rs` borrow rule).
        let data_start = 8u64.saturating_add(h.header_len);
        for t in &h.tensors {
            // The native graph is text-only: tower tensors are left out by the loader too.
            if nexus_ollama::arch::is_multimodal_tower_tensor(&t.name) {
                continue;
            }
            let as_stored = native.kquant
                && described.next().is_some_and(|(d, name, shape)| {
                    d == "BF16" && nexus_ollama::native_weights::bf16_matrix(name, shape)
                });
            let stored = t.data_offsets[1].saturating_sub(t.data_offsets[0]);
            let n = t
                .shape
                .iter()
                .try_fold(1u64, |a, &d| a.checked_mul(d))
                .unwrap_or(u64::MAX);
            let dt = t.dtype.to_ascii_uppercase();
            let aligned = data_start.saturating_add(t.data_offsets[0]) % 4 == 0;
            let res = match (layout, dt.as_str()) {
                (RuntimeLayout::AsStored, _) | (_, "F16") => stored,
                (_, "F32") if aligned => stored,
                _ if as_stored => stored,
                _ => {
                    // Mirrors `compiler::encode_tensor` under the default Q8_0 policy, on the canonical name.
                    let (canon, _) = nexus_ollama::canonicalize_tensor_name(&t.name);
                    let keep_f32 = t.shape.len() <= 1
                        || canon.contains("_norm")
                        || canon.ends_with(".bias")
                        || canon.contains("ssm.a_log")
                        || canon.contains("ssm.d_skip")
                        || canon.contains("ssm.conv1d")
                        || canon.contains("ssm.dt_proj");
                    let is_2d = t.shape.len() == 2 && t.shape.iter().all(|&d| d > 0);
                    if is_2d && !keep_f32 && t.shape[1] % 32 == 0 {
                        (n / 32).saturating_mul(34)
                    } else if keep_f32 {
                        n.saturating_mul(4)
                    } else {
                        n.saturating_mul(2)
                    }
                }
            };
            let e = dtype_bytes.entry(dt).or_insert(0);
            *e = e.saturating_add(stored);
            rows.push((
                t.name.clone(),
                t.shape.first().copied().unwrap_or(1),
                stored,
                res,
                n,
            ));
        }
    }
    let (params, file_b, res_b, active_b) = accumulate(&rows, moe);
    Ok(ModelFacts {
        name: label,
        arch,
        params,
        file_tensor_bytes: file_b,
        resident_bytes: res_b,
        active_bytes_per_token: active_b,
        kv_bytes_per_token: kv_b,
        moe,
        dtype_bytes,
    })
}

/// Facts of a compiled `.nexus` (v1) file from its manifest: tensors run in place, so resident bytes are the
/// stored bytes; KV bytes come from the architecture (attention layers x 2 x KV heads x head dim x f32).
///
/// Security: `NexusFile::open` verifies the manifest digest before anything is read (NIST SI-7); tensor data is
/// not touched here.
fn nexus_facts(path: &Path) -> Result<ModelFacts, String> {
    let label = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let file = nexus_ollama::NexusFile::open(path)
        .map_err(|_| format!("{label}: not a GGUF, safetensors or readable .nexus file"))?;
    Ok(manifest_facts(label, file.manifest()))
}

/// Facts from a `.nexus` manifest (shared by `.nexus` files and the `.nexus` payload inside a compiled `.nxm`).
fn manifest_facts(label: String, m: &nexus_ollama::NexusManifest) -> ModelFacts {
    let a = &m.architecture;
    let moe = match (a.num_experts_per_tok, a.num_experts) {
        (Some(u), Some(e)) if e > 1 && u > 0 => Some((u as u64, e as u64)),
        _ => None,
    };
    let attn_layers = m
        .layers
        .iter()
        .filter(|l| {
            matches!(
                l.kind,
                nexus_ollama::LayerKind::AttentionMlp | nexus_ollama::LayerKind::AttentionMoe
            )
        })
        .count() as u64;
    let kv_b = attn_layers
        .saturating_mul(2)
        .saturating_mul(a.num_kv_heads as u64)
        .saturating_mul(a.head_dim as u64)
        .saturating_mul(4);
    let mut dtype_bytes = std::collections::BTreeMap::<String, u64>::new();
    let rows: Vec<_> = m
        .tensors
        .iter()
        .map(|t| {
            let n = t
                .shape
                .iter()
                .try_fold(1u64, |acc, &d| acc.checked_mul(d as u64))
                .unwrap_or(u64::MAX);
            let e = dtype_bytes.entry(t.dtype.as_str().to_string()).or_insert(0);
            *e = e.saturating_add(t.byte_len);
            (
                t.name.clone(),
                t.shape.first().copied().unwrap_or(1) as u64,
                t.byte_len,
                t.byte_len,
                n,
            )
        })
        .collect();
    let (params, file_b, res_b, active_b) = accumulate(&rows, moe);
    ModelFacts {
        name: label,
        arch: a.family.chars().take(64).collect(),
        params,
        file_tensor_bytes: file_b,
        resident_bytes: res_b,
        active_bytes_per_token: active_b,
        kv_bytes_per_token: kv_b,
        moe,
        dtype_bytes,
    }
}

/// Memory-fit verdict for one model on this machine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FitVerdict {
    /// `fits`, `tight` or `wont-fit`.
    pub verdict: String,
    /// Resident weights x 1.10 + full KV at `ctx` + 256 MiB working headroom.
    pub ram_needed_bytes: u64,
    pub ram_available_bytes: u64,
    pub resident_bytes: u64,
    pub kv_bytes_at_ctx: u64,
    pub ctx: u64,
}

/// Fit verdict: `fits` when the need is within 70 % of available RAM, `tight` up to 85 % (the CLI's fit line, which
/// leaves room for the OS and other apps), `wont-fit` above that.
pub fn verdict(
    resident_bytes: u64,
    kv_bytes_per_token: u64,
    ctx: u64,
    ram_available_bytes: u64,
) -> FitVerdict {
    let kv = kv_bytes_per_token.saturating_mul(ctx);
    // SECURITY: u128 math, no overflow on huge headers (CWE-190).
    let need = (resident_bytes as u128 * 110 / 100) + kv as u128 + (256u128 << 20);
    let avail = ram_available_bytes as u128;
    let v = if need * 100 <= avail * 70 {
        "fits"
    } else if need * 100 <= avail * 85 {
        "tight"
    } else {
        "wont-fit"
    };
    FitVerdict {
        verdict: v.into(),
        ram_needed_bytes: need.min(u64::MAX as u128) as u64,
        ram_available_bytes,
        resident_bytes,
        kv_bytes_at_ctx: kv,
        ctx,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_bands() {
        let gib = 1u64 << 30;
        assert_eq!(verdict(gib, 0, 0, 16 * gib).verdict, "fits");
        assert_eq!(verdict(10 * gib, 0, 0, 16 * gib).verdict, "tight");
        assert_eq!(verdict(15 * gib, 0, 0, 16 * gib).verdict, "wont-fit");
        assert_eq!(
            verdict(u64::MAX, u64::MAX, u64::MAX, 16 * gib).verdict,
            "wont-fit"
        );
        assert_eq!(
            verdict(gib, 1 << 20, 4096, 16 * gib).kv_bytes_at_ctx,
            4 * gib
        );
    }

    /// NTI-31: the desktop Discover fit badge (claude-rust core `hub::fit_verdict`) checks the same shared cases,
    /// so the badge and `nexus-fit` cannot drift apart.
    #[test]
    fn verdict_matches_shared_desktop_fixture() {
        let text = include_str!("../../../claude-rust/parity/fit-verdict-cases.json");
        let cases: serde_json::Value = serde_json::from_str(text).unwrap();
        let list = cases["cases"].as_array().unwrap();
        assert!(list.len() >= 20);
        for c in list {
            let v = verdict(
                c["resident"].as_u64().unwrap(),
                c["kvPerToken"].as_u64().unwrap(),
                c["ctx"].as_u64().unwrap(),
                c["available"].as_u64().unwrap(),
            );
            assert_eq!(v.verdict, c["verdict"].as_str().unwrap(), "{c}");
        }
    }

    #[test]
    fn non_gguf_is_refused_without_path_leak() {
        let dir = std::env::temp_dir().join(format!("nexus-fitfacts-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("junk.gguf");
        std::fs::write(&f, b"not a gguf").unwrap();
        let e = model_facts(&f, RuntimeLayout::Nexus).unwrap_err();
        assert!(e.starts_with("junk.gguf:"), "{e}");
        assert!(!e.contains(dir.to_string_lossy().as_ref()));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
