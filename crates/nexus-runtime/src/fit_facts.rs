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
// Dependencies: `nexus_detect` (workspace crate). Removal: move the items back into bin/nexus-fit.rs.
// =============================================================================

use nexus_detect::acquire::Limits;
use nexus_detect::gguf::{read_gguf_header, read_gguf_tensors, GgufHeader, GgufMeta, GgufTensor};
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
    /// The NEXUS native engine today: F32/F16/Q8_0/Q4_0 run zero-copy from the file;
    /// every other type (K-quants, IQ, BF16, ...) is transcoded to Q8_0 at load
    /// (`crates/nexus-ollama/src/direct.rs`, NFL-1). KV cache is f32 (`KvLayerCache`).
    Nexus,
    /// A runtime that executes every GGUF type as stored (what NFL-2 native K-quant
    /// kernels would give NEXUS). KV assumed f16.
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

/// Bytes the tensor occupies in RAM under `layout`.
pub fn resident_bytes(t: &GgufTensor, stored: u64, layout: RuntimeLayout) -> u64 {
    match layout {
        RuntimeLayout::AsStored => stored,
        RuntimeLayout::Nexus => match t.ggml_type {
            // Zero-copy types (direct.rs keeps them as views into the file map).
            0 | 1 | 2 | 8 => stored,
            // Everything else is transcoded to Q8_0: 34 bytes per 32 weights.
            _ => elems(t).div_ceil(32).saturating_mul(34),
        },
    }
}

/// Reads the header and tensor table of one GGUF file and derives [`ModelFacts`].
///
/// # Errors
/// A display-safe message naming only the file's base name (CWE-209).
pub fn model_facts(path: &Path, layout: RuntimeLayout) -> Result<ModelFacts, String> {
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

    // Unknown types: size from the gap to the next tensor offset (offsets are sorted
    // by the writer; we sort to be safe). The last tensor ends at the file end.
    let mut by_off: Vec<&GgufTensor> = tensors.iter().collect();
    by_off.sort_by_key(|t| t.offset);
    let has_output = tensors.iter().any(|t| t.name == "output.weight");

    let (mut params, mut file_b, mut res_b, mut active_b, mut kv_b) =
        (0u64, 0u64, 0u64, 0u64, 0u64);
    let mut dtype_bytes = std::collections::BTreeMap::<String, u64>::new();
    for (i, t) in by_off.iter().enumerate() {
        let stored = stored_bytes(t).unwrap_or_else(|| {
            let next = by_off.get(i + 1).map(|n| n.offset).unwrap_or(t.offset);
            next.saturating_sub(t.offset)
        });
        let res = resident_bytes(t, stored, layout);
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
