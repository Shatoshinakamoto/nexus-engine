// =============================================================================
// File: crates/nexus-ollama/src/synth.rs
// Purpose: Deterministic synthetic model fixture builders for CI, unit, and
//          runtime verification without downloading multi-GB weights. Emits
//          spec-compliant GGUF v3 (Q4_0/Q8_0/F16/F32, and a Q2_K/Q3_K mix),
//          HuggingFace `.safetensors` + `config.json` + `tokenizer.json` (Sparse
//          MoE, Mamba SSM, Hybrid Attention+SSM), and local Ollama OCI stores
//          with valid SHA-256 blobs.
// Inputs/Outputs: Writes deterministic binary model fixtures to caller-chosen
//                 filesystem paths using SplitMix64 PRNG weights.
// Trust Boundaries: Output paths provided by CLI or test callers.
// Security Controls:
//   - NIST SP 800-53 SC-13 (FIPS 180-4): Computes genuine SHA-256 digests for
//     all synthetic Ollama blobs so `--verify-digest` verification passes.
//   - OWASP ASVS L2 V5.1: Generates valid, bounds-compliant binary headers.
//   - CWE-330 note: Deterministic SplitMix64 is used strictly for reproducible
//     synthetic ML test weights, NEVER for cryptographic keys or tokens.
// Dependencies: `serde_json`, `sha2`, `hex`, `crate::{ollama, quant}`.
// =============================================================================

use crate::error::{fmt_err, Result};
use crate::ollama::{
    parse_ollama_manifest, OllamaModelEntry, MEDIA_TYPE_MODEL, MEDIA_TYPE_PARAMS,
    MEDIA_TYPE_SYSTEM, MEDIA_TYPE_TEMPLATE,
};
use crate::quant::{f32_to_f16, quantize_q4_0, quantize_q8_0, GgmlType};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Deterministic non-cryptographic PRNG (SplitMix64) for reproducible ML test weights.
struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Returns a small coherent weight in `[-scale, +scale]`.
    fn next_weight(&mut self, scale: f32) -> f32 {
        let u = (self.next_u64() >> 40) as f32 / ((1u32 << 24) as f32);
        (u * 2.0 - 1.0) * scale
    }

    fn vec(&mut self, len: usize, scale: f32) -> Vec<f32> {
        (0..len).map(|_| self.next_weight(scale)).collect()
    }
}

/// Builds a compact 128-token vocabulary covering special tokens, printable ASCII, and common words.
fn synthetic_vocab() -> Vec<String> {
    let mut vocab = Vec::with_capacity(128);
    vocab.push("<unk>".to_string()); // 0
    vocab.push("<s>".to_string()); // 1
    vocab.push("</s>".to_string()); // 2
    vocab.push("\n".to_string()); // 3
    let words = [
        "hello", "world", "nexus", "engine", "model", "the", "a", "is", "of", "to", "in", "and",
        "for", "with", "fast", "sparse", "ternary", "mamba", "moe", "token", "layer", "graph",
        "code", "math", "test", "ok", "yes", "no", " ",
    ];
    for w in words {
        vocab.push(w.to_string());
    }
    // Fill remaining slots with printable ASCII characters up to 128 tokens.
    let mut ch = 33u8;
    while vocab.len() < 128 {
        if ch <= 126 {
            vocab.push((ch as char).to_string());
            ch += 1;
        } else {
            vocab.push(format!("<tok_{}>", vocab.len()));
        }
    }
    vocab
}

fn synthetic_tokenizer_json(vocab: &[String]) -> serde_json::Value {
    let mut vocab_map = serde_json::Map::new();
    for (i, tok) in vocab.iter().enumerate() {
        vocab_map.insert(tok.clone(), serde_json::json!(i));
    }
    serde_json::json!({
        "version": "1.0",
        "model": {
            "type": "BPE",
            "vocab": vocab_map,
            "merges": []
        }
    })
}

/// Writes a spec-compliant `.safetensors` file from `(name, dtype, shape, raw_bytes)` entries.
pub fn write_safetensors_file(
    path: &Path,
    metadata: &BTreeMap<String, String>,
    tensors: &[(&str, &str, Vec<usize>, Vec<u8>)],
) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let mut header = serde_json::Map::new();
    if !metadata.is_empty() {
        let mut meta_map = serde_json::Map::new();
        for (k, v) in metadata {
            meta_map.insert(k.clone(), serde_json::Value::String(v.clone()));
        }
        header.insert(
            "__metadata__".to_string(),
            serde_json::Value::Object(meta_map),
        );
    }

    let mut offset = 0usize;
    for (name, dtype, shape, bytes) in tensors {
        let end = offset + bytes.len();
        header.insert(
            (*name).to_string(),
            serde_json::json!({
                "dtype": dtype,
                "shape": shape,
                "data_offsets": [offset, end]
            }),
        );
        offset = end;
    }

    let header_bytes = serde_json::to_vec(&serde_json::Value::Object(header))?;
    let mut out = Vec::with_capacity(8 + header_bytes.len() + offset);
    out.extend_from_slice(&(header_bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(&header_bytes);
    for (_, _, _, bytes) in tensors {
        out.extend_from_slice(bytes);
    }
    fs::write(path, out)?;
    Ok(())
}

fn f32_slice_to_le_bytes(vals: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(vals.len() * 4);
    for &v in vals {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

fn f32_slice_to_f16_bytes(vals: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(vals.len() * 2);
    for &v in vals {
        out.extend_from_slice(&f32_to_f16(v).to_le_bytes());
    }
    out
}

fn gguf_push_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn gguf_push_kv_u32(buf: &mut Vec<u8>, key: &str, v: u32) {
    gguf_push_str(buf, key);
    buf.extend_from_slice(&4u32.to_le_bytes());
    buf.extend_from_slice(&v.to_le_bytes());
}

fn gguf_push_kv_bool(buf: &mut Vec<u8>, key: &str, v: bool) {
    gguf_push_str(buf, key);
    buf.extend_from_slice(&7u32.to_le_bytes());
    buf.push(u8::from(v));
}

fn gguf_push_kv_f32(buf: &mut Vec<u8>, key: &str, v: f32) {
    gguf_push_str(buf, key);
    buf.extend_from_slice(&6u32.to_le_bytes());
    buf.extend_from_slice(&v.to_le_bytes());
}

fn gguf_push_kv_str(buf: &mut Vec<u8>, key: &str, v: &str) {
    gguf_push_str(buf, key);
    buf.extend_from_slice(&8u32.to_le_bytes());
    gguf_push_str(buf, v);
}

fn gguf_push_kv_str_array(buf: &mut Vec<u8>, key: &str, items: &[String]) {
    gguf_push_str(buf, key);
    buf.extend_from_slice(&9u32.to_le_bytes()); // ARRAY
    buf.extend_from_slice(&8u32.to_le_bytes()); // STRING
    buf.extend_from_slice(&(items.len() as u64).to_le_bytes());
    for s in items {
        gguf_push_str(buf, s);
    }
}

fn gguf_push_kv_f32_array(buf: &mut Vec<u8>, key: &str, items: &[f32]) {
    gguf_push_str(buf, key);
    buf.extend_from_slice(&9u32.to_le_bytes()); // ARRAY
    buf.extend_from_slice(&6u32.to_le_bytes()); // FLOAT32
    buf.extend_from_slice(&(items.len() as u64).to_le_bytes());
    for &v in items {
        buf.extend_from_slice(&v.to_le_bytes());
    }
}

/// Builds a genuine, spec-compliant GGUF v3 Dense Transformer (`llama` family)
/// with 2 layers, `hidden=64`, `heads=4`, `kv_heads=2`, `head_dim=16`,
/// `intermediate=128`, `vocab=128`, mixing real `Q4_0`, `Q8_0`, `F16`, and `F32`
/// tensors plus full `tokenizer.ggml.*` metadata.
pub fn build_synthetic_transformer_gguf(out_path: &Path) -> Result<PathBuf> {
    build_transformer_gguf(out_path, false)
}

/// Metadata entries every synthetic transformer GGUF carries (19; the packed-MoE form adds 2 expert counts).
const KV_COUNT_BASE: usize = 19;

/// Builds the dense synthetic transformer (or, with `family = "granitemoe"`, the packed MoE one) as a model
/// variant, so tests can exercise the runtime's per-family features on CPU-sized weights (RCR-3):
/// - `"gemma2"`: embedding times sqrt(hidden), GeGLU, sandwich post-norms, attention and final logit soft-caps and a
///   2-token sliding window on every other layer;
/// - `"granite"` / `"granitemoe"`: embedding scale, attention scale, residual scale and logit scale;
/// - `"gemma3"` (PRC-22): Gemma 2's sandwich norms and GeGLU without the attention soft-cap, Q/K norms, a 2-token
///   window on layer 0 only (pattern 2), local RoPE base 10,000 and linear RoPE scaling (factor 2) on the global layer;
/// - `"qwen3moe"` (PRC-22): packed MoE (3 experts, top 2, renormalised) with Q/K norms;
/// - `"qwen2moe"` (PRC-22): packed MoE without renormalisation plus a sigmoid-gated shared expert.
///
/// # Errors
/// Any other family (`Error::Unsupported`), or a write failure.
///
/// # Security
/// Writes only to `out_path`; deterministic, non-cryptographic weights (CWE-330 note above).
pub fn build_synthetic_variant_gguf(out_path: &Path, family: &str) -> Result<PathBuf> {
    match family {
        "gemma2" | "gemma3" | "granite" => build_transformer_gguf_as(out_path, false, family),
        "granitemoe" | "qwen3moe" | "qwen2moe" => build_transformer_gguf_as(out_path, true, family),
        _ => Err(crate::Error::Unsupported(format!(
            "no synthetic variant for family '{family}'"
        ))),
    }
}

/// Builds a tiny GGUF with stacked gate/up/down MoE tensors for conversion tests.
pub fn build_synthetic_packed_moe_gguf(out_path: &Path) -> Result<PathBuf> {
    build_transformer_gguf(out_path, true)
}

/// Builds a tiny DeepSeek-V2 style GGUF (`deepseek2` architecture, NRT-3) for the native MLA / MoE inference and
/// LoRA training tests: 2 blocks (block 0 dense, block 1 MoE with 8 routed experts, top 2, and one shared expert),
/// `hidden=64`, 4 heads of `qk_nope=8 + qk_rope=4` key dims and `v_head=8`, `kv_lora_rank=16`, YaRN RoPE (factor 4,
/// original context 64). With `v3 = true` the file is DeepSeek-V3 shaped instead: low-rank queries
/// (`q_lora_rank=24`), sigmoid gating with a selection-only bias (`exp_probs_b`), 4 expert groups of which 2 are kept,
/// renormalised weights and a routed scale of 2.5. All tensors are F32 (F16 embeddings) so both the engine and the
/// trainer read identical values.
///
/// # Security
/// Writes only to `out_path`; deterministic, non-cryptographic weights (CWE-330 note above).
pub fn build_synthetic_deepseek2_gguf(out_path: &Path, v3: bool) -> Result<PathBuf> {
    build_deepseek2_gguf(out_path, v3, None)
}

/// [`build_synthetic_deepseek2_gguf`] with the key and value weights of the latent attention (`attn_kv_b`) in random
/// blocks of the K-quant type `latent` and a latent of 256, the smallest that fills a block (BML-14 tests of the step
/// that reads these weights packed).
///
/// # Errors
/// A type that `random_kquant_blocks` cannot write; otherwise only file errors.
pub fn build_synthetic_deepseek2_packed_gguf(
    out_path: &Path,
    v3: bool,
    latent: GgmlType,
) -> Result<PathBuf> {
    build_deepseek2_gguf(out_path, v3, Some(latent))
}

/// Shared body of the two DeepSeek fixtures.
fn build_deepseek2_gguf(out_path: &Path, v3: bool, latent: Option<GgmlType>) -> Result<PathBuf> {
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut rng = DeterministicRng::new(if v3 { 0x5EED_D5E3 } else { 0x5EED_D5E2 });
    let vocab = synthetic_vocab();
    let vocab_size = vocab.len();
    let (hidden, n_layers, n_heads) = (64usize, 2usize, 4usize);
    let (dn, dr, dv) = (8usize, 4usize, 8usize);
    let r = if latent.is_some() { 256usize } else { 16 };
    let q_rank = 24usize;
    let hd = dn + dr;
    let (inter, inter_e, inter_s, experts, used) = (64usize, 32usize, 32usize, 8usize, 2usize);
    let alignment = 32usize;
    let mut tensors: Vec<(String, Vec<u64>, GgmlType, Vec<u8>)> = Vec::new();
    let f32t = |tensors: &mut Vec<(String, Vec<u64>, GgmlType, Vec<u8>)>,
                name: String,
                dims: Vec<usize>,
                v: Vec<f32>| {
        tensors.push((
            name,
            dims.iter().map(|&d| d as u64).collect(),
            GgmlType::F32,
            f32_slice_to_le_bytes(&v),
        ));
    };
    let emb = rng.vec(vocab_size * hidden, 0.5);
    tensors.push((
        "token_embd.weight".into(),
        vec![hidden as u64, vocab_size as u64],
        GgmlType::F16,
        f32_slice_to_f16_bytes(&emb),
    ));
    for l in 0..n_layers {
        // Norm weights near one but not equal, so a missed norm changes the result.
        let near_one = |rng: &mut DeterministicRng, n: usize| -> Vec<f32> {
            (0..n).map(|_| 1.0 + rng.next_weight(0.2)).collect()
        };
        let v = near_one(&mut rng, hidden);
        f32t(
            &mut tensors,
            format!("blk.{l}.attn_norm.weight"),
            vec![hidden],
            v,
        );
        if v3 {
            let v = rng.vec(q_rank * hidden, 0.2);
            f32t(
                &mut tensors,
                format!("blk.{l}.attn_q_a.weight"),
                vec![hidden, q_rank],
                v,
            );
            let v = near_one(&mut rng, q_rank);
            f32t(
                &mut tensors,
                format!("blk.{l}.attn_q_a_norm.weight"),
                vec![q_rank],
                v,
            );
            let v = rng.vec(n_heads * hd * q_rank, 0.3);
            f32t(
                &mut tensors,
                format!("blk.{l}.attn_q_b.weight"),
                vec![q_rank, n_heads * hd],
                v,
            );
        } else {
            let v = rng.vec(n_heads * hd * hidden, 0.2);
            f32t(
                &mut tensors,
                format!("blk.{l}.attn_q.weight"),
                vec![hidden, n_heads * hd],
                v,
            );
        }
        let v = rng.vec((r + dr) * hidden, 0.2);
        f32t(
            &mut tensors,
            format!("blk.{l}.attn_kv_a_mqa.weight"),
            vec![hidden, r + dr],
            v,
        );
        let v = near_one(&mut rng, r);
        f32t(
            &mut tensors,
            format!("blk.{l}.attn_kv_a_norm.weight"),
            vec![r],
            v,
        );
        let (name, rows) = (format!("blk.{l}.attn_kv_b.weight"), n_heads * (dn + dv));
        match latent {
            None => {
                let v = rng.vec(rows * r, 0.3);
                f32t(&mut tensors, name, vec![r, rows], v);
            }
            Some(ty) => {
                let blocks = random_kquant_blocks(&mut rng, ty, rows * r)?;
                tensors.push((name, vec![r as u64, rows as u64], ty, blocks));
            }
        }
        let v = rng.vec(hidden * n_heads * dv, 0.2);
        f32t(
            &mut tensors,
            format!("blk.{l}.attn_output.weight"),
            vec![n_heads * dv, hidden],
            v,
        );
        let v = near_one(&mut rng, hidden);
        f32t(
            &mut tensors,
            format!("blk.{l}.ffn_norm.weight"),
            vec![hidden],
            v,
        );
        if l == 0 {
            for (n, dims) in [
                ("ffn_gate", vec![hidden, inter]),
                ("ffn_up", vec![hidden, inter]),
                ("ffn_down", vec![inter, hidden]),
            ] {
                let v = rng.vec(inter * hidden, 0.2);
                f32t(&mut tensors, format!("blk.{l}.{n}.weight"), dims, v);
            }
        } else {
            let v = rng.vec(experts * hidden, 0.5);
            f32t(
                &mut tensors,
                format!("blk.{l}.ffn_gate_inp.weight"),
                vec![hidden, experts],
                v,
            );
            if v3 {
                let v = rng.vec(experts, 0.3);
                f32t(
                    &mut tensors,
                    format!("blk.{l}.exp_probs_b.bias"),
                    vec![experts],
                    v,
                );
            }
            for (n, dims) in [
                ("ffn_gate_exps", vec![hidden, inter_e, experts]),
                ("ffn_up_exps", vec![hidden, inter_e, experts]),
                ("ffn_down_exps", vec![inter_e, hidden, experts]),
            ] {
                let v = rng.vec(experts * inter_e * hidden, 0.25);
                f32t(&mut tensors, format!("blk.{l}.{n}.weight"), dims, v);
            }
            for (n, dims) in [
                ("ffn_gate_shexp", vec![hidden, inter_s]),
                ("ffn_up_shexp", vec![hidden, inter_s]),
                ("ffn_down_shexp", vec![inter_s, hidden]),
            ] {
                let v = rng.vec(inter_s * hidden, 0.2);
                f32t(&mut tensors, format!("blk.{l}.{n}.weight"), dims, v);
            }
        }
    }
    let v = (0..hidden).map(|_| 1.0 + rng.next_weight(0.2)).collect();
    f32t(&mut tensors, "output_norm.weight".into(), vec![hidden], v);
    let v = rng.vec(vocab_size * hidden, 0.3);
    f32t(
        &mut tensors,
        "output.weight".into(),
        vec![hidden, vocab_size],
        v,
    );

    // Metadata goes into its own buffer first so the key count is exact.
    let mut kv = Vec::new();
    let mut n_kv = 0u64;
    let u32kv = |kv: &mut Vec<u8>, k: &str, v: u32| {
        gguf_push_kv_u32(kv, k, v);
    };
    let a = "deepseek2";
    gguf_push_kv_str(&mut kv, "general.architecture", a);
    gguf_push_kv_str(&mut kv, "general.name", "nexus-synthetic-deepseek2");
    n_kv += 2;
    for (k, v) in [
        ("general.alignment".to_string(), alignment as u32),
        (format!("{a}.block_count"), n_layers as u32),
        (format!("{a}.embedding_length"), hidden as u32),
        (format!("{a}.feed_forward_length"), inter as u32),
        (format!("{a}.expert_feed_forward_length"), inter_e as u32),
        (format!("{a}.expert_shared_count"), 1),
        (format!("{a}.leading_dense_block_count"), 1),
        (format!("{a}.expert_count"), experts as u32),
        (format!("{a}.expert_used_count"), used as u32),
        (format!("{a}.attention.head_count"), n_heads as u32),
        (format!("{a}.attention.head_count_kv"), n_heads as u32),
        (format!("{a}.attention.key_length"), hd as u32),
        (format!("{a}.attention.value_length"), dv as u32),
        (format!("{a}.attention.kv_lora_rank"), r as u32),
        (format!("{a}.rope.dimension_count"), dr as u32),
        (format!("{a}.rope.scaling.original_context_length"), 64),
        (format!("{a}.context_length"), 512),
        ("tokenizer.ggml.bos_token_id".to_string(), 1),
        ("tokenizer.ggml.eos_token_id".to_string(), 2),
    ] {
        u32kv(&mut kv, &k, v);
        n_kv += 1;
    }
    if v3 {
        for (k, v) in [
            (format!("{a}.attention.q_lora_rank"), q_rank as u32),
            (format!("{a}.expert_gating_func"), 2),
            (format!("{a}.expert_group_count"), 4),
            (format!("{a}.expert_group_used_count"), 2),
        ] {
            u32kv(&mut kv, &k, v);
            n_kv += 1;
        }
        gguf_push_kv_bool(&mut kv, &format!("{a}.expert_weights_norm"), true);
        gguf_push_kv_f32(&mut kv, &format!("{a}.expert_weights_scale"), 2.5);
        n_kv += 2;
    }
    for (k, v) in [
        (format!("{a}.attention.layer_norm_rms_epsilon"), 1e-6f32),
        (format!("{a}.rope.freq_base"), 10_000.0),
        (format!("{a}.rope.scaling.factor"), 4.0),
        (format!("{a}.rope.scaling.yarn_log_multiplier"), 0.1),
    ] {
        gguf_push_kv_f32(&mut kv, &k, v);
        n_kv += 1;
    }
    gguf_push_kv_str(&mut kv, &format!("{a}.rope.scaling.type"), "yarn");
    gguf_push_kv_str(&mut kv, "tokenizer.ggml.model", "llama");
    gguf_push_kv_str(&mut kv, "tokenizer.ggml.pre", "default");
    gguf_push_kv_bool(&mut kv, "tokenizer.ggml.add_space_prefix", false);
    gguf_push_kv_str_array(&mut kv, "tokenizer.ggml.tokens", &vocab);
    let scores: Vec<f32> = (0..vocab_size).map(|i| -(i as f32) * 0.05).collect();
    gguf_push_kv_f32_array(&mut kv, "tokenizer.ggml.scores", &scores);
    gguf_push_kv_str(
        &mut kv,
        "tokenizer.chat_template",
        "{{ if .System }}System: {{ .System }}\n{{ end }}User: {{ .Prompt }}\nAssistant:",
    );
    n_kv += 7;

    let mut buf = Vec::new();
    buf.extend_from_slice(b"GGUF");
    buf.extend_from_slice(&3u32.to_le_bytes());
    buf.extend_from_slice(&(tensors.len() as u64).to_le_bytes());
    buf.extend_from_slice(&n_kv.to_le_bytes());
    buf.extend_from_slice(&kv);
    let mut rel_offsets = Vec::with_capacity(tensors.len());
    let mut cur_rel = 0u64;
    for (_, _, _, raw) in &tensors {
        cur_rel += (alignment as u64 - (cur_rel % alignment as u64)) % alignment as u64;
        rel_offsets.push(cur_rel);
        cur_rel += raw.len() as u64;
    }
    for ((name, dims, ty, _), &rel_off) in tensors.iter().zip(rel_offsets.iter()) {
        gguf_push_str(&mut buf, name);
        buf.extend_from_slice(&(dims.len() as u32).to_le_bytes());
        for &d in dims {
            buf.extend_from_slice(&d.to_le_bytes());
        }
        buf.extend_from_slice(&ty.id().to_le_bytes());
        buf.extend_from_slice(&rel_off.to_le_bytes());
    }
    let hdr_pad = (alignment - (buf.len() % alignment)) % alignment;
    buf.resize(buf.len() + hdr_pad, 0);
    let data_start = buf.len();
    for ((_, _, _, raw), &rel_off) in tensors.iter().zip(rel_offsets.iter()) {
        let target = data_start + rel_off as usize;
        if buf.len() < target {
            buf.resize(target, 0);
        }
        buf.extend_from_slice(raw);
    }
    fs::write(out_path, buf)?;
    Ok(out_path.to_path_buf())
}

/// Writes a tiny synthetic Qwen3.5 GGUF (architecture `qwen35`, or `qwen35moe` with `moe`): three Gated DeltaNet
/// layers and one gated full-attention layer (every 4th), plus one multi-token-prediction (`nextn`) block that the
/// converter must leave out. `fused` writes the llama.cpp layout with `attn_qkv_gate` / `ssm_beta_alpha`; otherwise
/// the separate `attn_qkv` / `attn_gate` / `ssm_beta` / `ssm_alpha` tensors. The weights are the same either way, so
/// both layouts must give identical logits. Value heads (4) are twice the key heads (2) to exercise the head mapping.
///
/// # Security
/// Writes only to `out_path`; deterministic values, no randomness from the OS (test fixture).
pub fn build_synthetic_qwen35_gguf(out_path: &Path, moe: bool, fused: bool) -> Result<PathBuf> {
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut rng = DeterministicRng::new(if moe { 0x5EED_0035 } else { 0x5EED_0350 });
    let vocab = synthetic_vocab();
    let vocab_size = vocab.len();
    let (hidden, n_main, n_heads, n_kv, hd, rope) =
        (64usize, 4usize, 4usize, 2usize, 16usize, 8usize);
    let (nk, nv, dk, dv, kw) = (2usize, 4usize, 8usize, 8usize, 4usize);
    let conv = 2 * nk * dk + nv * dv;
    let (inter, inter_e, experts, used) = (64usize, 32usize, 4usize, 2usize);
    let alignment = 32usize;
    let mut tensors: Vec<(String, Vec<u64>, GgmlType, Vec<u8>)> = Vec::new();
    let f32t = |tensors: &mut Vec<(String, Vec<u64>, GgmlType, Vec<u8>)>,
                name: String,
                dims: Vec<usize>,
                v: Vec<f32>| {
        tensors.push((
            name,
            dims.iter().map(|&d| d as u64).collect(),
            GgmlType::F32,
            f32_slice_to_le_bytes(&v),
        ));
    };
    let emb = rng.vec(vocab_size * hidden, 0.5);
    f32t(
        &mut tensors,
        "token_embd.weight".into(),
        vec![hidden, vocab_size],
        emb,
    );
    let near_one = |rng: &mut DeterministicRng, n: usize| -> Vec<f32> {
        (0..n).map(|_| 1.0 + rng.next_weight(0.2)).collect()
    };
    for l in 0..=n_main {
        let attn = l % 4 == 3 || l == n_main;
        let v = near_one(&mut rng, hidden);
        f32t(
            &mut tensors,
            format!("blk.{l}.attn_norm.weight"),
            vec![hidden],
            v,
        );
        if attn {
            let v = rng.vec(2 * n_heads * hd * hidden, 0.2);
            f32t(
                &mut tensors,
                format!("blk.{l}.attn_q.weight"),
                vec![hidden, 2 * n_heads * hd],
                v,
            );
            for n in ["attn_k", "attn_v"] {
                let v = rng.vec(n_kv * hd * hidden, 0.2);
                f32t(
                    &mut tensors,
                    format!("blk.{l}.{n}.weight"),
                    vec![hidden, n_kv * hd],
                    v,
                );
            }
            for n in ["attn_q_norm", "attn_k_norm"] {
                let v = near_one(&mut rng, hd);
                f32t(&mut tensors, format!("blk.{l}.{n}.weight"), vec![hd], v);
            }
            let v = rng.vec(hidden * n_heads * hd, 0.2);
            f32t(
                &mut tensors,
                format!("blk.{l}.attn_output.weight"),
                vec![n_heads * hd, hidden],
                v,
            );
        } else {
            let qkv = rng.vec(conv * hidden, 0.2);
            let z = rng.vec(nv * dv * hidden, 0.2);
            let b = rng.vec(nv * hidden, 0.3);
            let a = rng.vec(nv * hidden, 0.3);
            if fused {
                let mut qz = qkv.clone();
                qz.extend_from_slice(&z);
                f32t(
                    &mut tensors,
                    format!("blk.{l}.attn_qkv_gate.weight"),
                    vec![hidden, conv + nv * dv],
                    qz,
                );
                let mut ba = b.clone();
                ba.extend_from_slice(&a);
                f32t(
                    &mut tensors,
                    format!("blk.{l}.ssm_beta_alpha.weight"),
                    vec![hidden, 2 * nv],
                    ba,
                );
            } else {
                f32t(
                    &mut tensors,
                    format!("blk.{l}.attn_qkv.weight"),
                    vec![hidden, conv],
                    qkv,
                );
                f32t(
                    &mut tensors,
                    format!("blk.{l}.attn_gate.weight"),
                    vec![hidden, nv * dv],
                    z,
                );
                f32t(
                    &mut tensors,
                    format!("blk.{l}.ssm_beta.weight"),
                    vec![hidden, nv],
                    b,
                );
                f32t(
                    &mut tensors,
                    format!("blk.{l}.ssm_alpha.weight"),
                    vec![hidden, nv],
                    a,
                );
            }
            let v = rng.vec(conv * kw, 0.4);
            f32t(
                &mut tensors,
                format!("blk.{l}.ssm_conv1d.weight"),
                vec![kw, conv],
                v,
            );
            // A = -exp(A_log) < 0, as llama.cpp stores it.
            let v: Vec<f32> = (0..nv)
                .map(|_| -(0.5 + rng.next_weight(0.4).abs()))
                .collect();
            f32t(&mut tensors, format!("blk.{l}.ssm_a"), vec![nv], v);
            let v = rng.vec(nv, 0.5);
            f32t(&mut tensors, format!("blk.{l}.ssm_dt.bias"), vec![nv], v);
            let v = near_one(&mut rng, dv);
            f32t(
                &mut tensors,
                format!("blk.{l}.ssm_norm.weight"),
                vec![dv],
                v,
            );
            let v = rng.vec(hidden * nv * dv, 0.2);
            f32t(
                &mut tensors,
                format!("blk.{l}.ssm_out.weight"),
                vec![nv * dv, hidden],
                v,
            );
        }
        let v = near_one(&mut rng, hidden);
        f32t(
            &mut tensors,
            format!("blk.{l}.post_attention_norm.weight"),
            vec![hidden],
            v,
        );
        if moe {
            let v = rng.vec(experts * hidden, 0.5);
            f32t(
                &mut tensors,
                format!("blk.{l}.ffn_gate_inp.weight"),
                vec![hidden, experts],
                v,
            );
            for (n, dims) in [
                ("ffn_gate_exps", vec![hidden, inter_e, experts]),
                ("ffn_up_exps", vec![hidden, inter_e, experts]),
                ("ffn_down_exps", vec![inter_e, hidden, experts]),
            ] {
                let v = rng.vec(experts * inter_e * hidden, 0.25);
                f32t(&mut tensors, format!("blk.{l}.{n}.weight"), dims, v);
            }
            for (n, dims) in [
                ("ffn_gate_shexp", vec![hidden, inter_e]),
                ("ffn_up_shexp", vec![hidden, inter_e]),
                ("ffn_down_shexp", vec![inter_e, hidden]),
            ] {
                let v = rng.vec(inter_e * hidden, 0.2);
                f32t(&mut tensors, format!("blk.{l}.{n}.weight"), dims, v);
            }
            let v = rng.vec(hidden, 0.3);
            f32t(
                &mut tensors,
                format!("blk.{l}.ffn_gate_inp_shexp.weight"),
                vec![hidden],
                v,
            );
        } else {
            for (n, dims) in [
                ("ffn_gate", vec![hidden, inter]),
                ("ffn_up", vec![hidden, inter]),
                ("ffn_down", vec![inter, hidden]),
            ] {
                let v = rng.vec(inter * hidden, 0.2);
                f32t(&mut tensors, format!("blk.{l}.{n}.weight"), dims, v);
            }
        }
        if l == n_main {
            // The nextn draft head's own tensors (left out by the converter with the whole block).
            let v = rng.vec(2 * hidden * hidden, 0.2);
            f32t(
                &mut tensors,
                format!("blk.{l}.nextn.eh_proj.weight"),
                vec![2 * hidden, hidden],
                v,
            );
            for n in ["nextn.enorm", "nextn.hnorm", "nextn.shared_head_norm"] {
                let v = near_one(&mut rng, hidden);
                f32t(&mut tensors, format!("blk.{l}.{n}.weight"), vec![hidden], v);
            }
        }
    }
    let v = (0..hidden).map(|_| 1.0 + rng.next_weight(0.2)).collect();
    f32t(&mut tensors, "output_norm.weight".into(), vec![hidden], v);

    let mut kv = Vec::new();
    let mut n_kv_keys = 0u64;
    let a = if moe { "qwen35moe" } else { "qwen35" };
    gguf_push_kv_str(&mut kv, "general.architecture", a);
    gguf_push_kv_str(&mut kv, "general.name", "nexus-synthetic-qwen35");
    n_kv_keys += 2;
    let mut u32s = vec![
        ("general.alignment".to_string(), alignment as u32),
        (format!("{a}.block_count"), (n_main + 1) as u32),
        (format!("{a}.nextn_predict_layers"), 1),
        (format!("{a}.embedding_length"), hidden as u32),
        (format!("{a}.feed_forward_length"), inter as u32),
        (format!("{a}.attention.head_count"), n_heads as u32),
        (format!("{a}.attention.head_count_kv"), n_kv as u32),
        (format!("{a}.attention.key_length"), hd as u32),
        (format!("{a}.attention.value_length"), hd as u32),
        (format!("{a}.rope.dimension_count"), rope as u32),
        (format!("{a}.context_length"), 512),
        (format!("{a}.ssm.conv_kernel"), kw as u32),
        (format!("{a}.ssm.state_size"), dk as u32),
        (format!("{a}.ssm.group_count"), nk as u32),
        (format!("{a}.ssm.time_step_rank"), nv as u32),
        (format!("{a}.ssm.inner_size"), (nv * dv) as u32),
        (format!("{a}.full_attention_interval"), 4),
        ("tokenizer.ggml.bos_token_id".to_string(), 1),
        ("tokenizer.ggml.eos_token_id".to_string(), 2),
    ];
    if moe {
        u32s.push((format!("{a}.expert_count"), experts as u32));
        u32s.push((format!("{a}.expert_used_count"), used as u32));
        u32s.push((format!("{a}.expert_feed_forward_length"), inter_e as u32));
        u32s.push((
            format!("{a}.expert_shared_feed_forward_length"),
            inter_e as u32,
        ));
    }
    for (k, v) in u32s {
        gguf_push_kv_u32(&mut kv, &k, v);
        n_kv_keys += 1;
    }
    for (k, v) in [
        (format!("{a}.attention.layer_norm_rms_epsilon"), 1e-6f32),
        (format!("{a}.rope.freq_base"), 10_000_000.0),
    ] {
        gguf_push_kv_f32(&mut kv, &k, v);
        n_kv_keys += 1;
    }
    gguf_push_kv_str(&mut kv, "tokenizer.ggml.model", "llama");
    gguf_push_kv_str(&mut kv, "tokenizer.ggml.pre", "default");
    gguf_push_kv_bool(&mut kv, "tokenizer.ggml.add_space_prefix", false);
    gguf_push_kv_str_array(&mut kv, "tokenizer.ggml.tokens", &vocab);
    let scores: Vec<f32> = (0..vocab_size).map(|i| -(i as f32) * 0.05).collect();
    gguf_push_kv_f32_array(&mut kv, "tokenizer.ggml.scores", &scores);
    gguf_push_kv_str(
        &mut kv,
        "tokenizer.chat_template",
        "{{ if .System }}System: {{ .System }}\n{{ end }}User: {{ .Prompt }}\nAssistant:",
    );
    n_kv_keys += 6;
    write_gguf(out_path, alignment, tensors, n_kv_keys, &kv)
}

/// Builds a tiny synthetic Gemma 4 26B-A4B-shaped GGUF (`gemma4`, NRT-3): 6 layers in a sliding, sliding, global
/// pattern (sliding window 4, head size 16 / 32, KV heads 2 / 1, no `attn_v` on global layers, proportional RoPE
/// through `rope_freqs`), every layer with the dense GeGLU MLP plus 8 experts (2 used) stored as one fused Q8_0
/// `ffn_gate_up_exps` slab and a Q8_0 `ffn_down_exps` slab, the router scale, per-expert output scales, the three
/// extra MoE norms, a layer output scale and a final logit soft-cap. Used to check the engine against an independent
/// float64 reference without the 25 GB real model.
///
/// # Security
/// Deterministic, non-cryptographic weights (CWE-330 note above); the output path is the caller's.
pub fn build_synthetic_gemma4_moe_gguf(out_path: &Path) -> Result<PathBuf> {
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut rng = DeterministicRng::new(0x5EED_0426);
    let vocab = synthetic_vocab();
    let vocab_size = vocab.len();
    let (hidden, layers, heads, hd_swa, hd_glob, kv_swa, kv_glob) =
        (64usize, 6usize, 2usize, 16usize, 32usize, 2usize, 1usize);
    let (inter, inter_e, experts, used, window) = (48usize, 32usize, 8usize, 2usize, 4usize);
    let alignment = 32usize;
    type T = Vec<(String, Vec<u64>, GgmlType, Vec<u8>)>;
    let f32t = |tensors: &mut T, name: String, dims: Vec<usize>, v: Vec<f32>| {
        tensors.push((
            name,
            dims.iter().map(|&d| d as u64).collect(),
            GgmlType::F32,
            f32_slice_to_le_bytes(&v),
        ));
    };
    let q8t = |tensors: &mut T, name: String, dims: Vec<usize>, v: Vec<f32>| -> Result<()> {
        tensors.push((
            name,
            dims.iter().map(|&d| d as u64).collect(),
            GgmlType::Q8_0,
            quantize_q8_0(&v)?,
        ));
        Ok(())
    };
    let near_one = |rng: &mut DeterministicRng, n: usize| -> Vec<f32> {
        (0..n).map(|_| 1.0 + rng.next_weight(0.2)).collect()
    };
    let mut tensors: T = Vec::new();
    let emb = rng.vec(vocab_size * hidden, 0.1);
    f32t(
        &mut tensors,
        "token_embd.weight".into(),
        vec![hidden, vocab_size],
        emb,
    );
    // Proportional RoPE factors of the global layers (one per rotary pair).
    let v = (0..hd_glob / 2)
        .map(|i| if i < hd_glob / 4 { 1.0 } else { 1e30 })
        .collect();
    f32t(
        &mut tensors,
        "rope_freqs.weight".into(),
        vec![hd_glob / 2],
        v,
    );
    let pattern: Vec<bool> = (0..layers).map(|l| l % 3 != 2).collect();
    for (l, &sliding) in pattern.iter().enumerate() {
        let (hd, kvh) = if sliding {
            (hd_swa, kv_swa)
        } else {
            (hd_glob, kv_glob)
        };
        let v = near_one(&mut rng, hidden);
        f32t(
            &mut tensors,
            format!("blk.{l}.attn_norm.weight"),
            vec![hidden],
            v,
        );
        let v = rng.vec(heads * hd * hidden, 0.2);
        f32t(
            &mut tensors,
            format!("blk.{l}.attn_q.weight"),
            vec![hidden, heads * hd],
            v,
        );
        let v = rng.vec(kvh * hd * hidden, 0.2);
        f32t(
            &mut tensors,
            format!("blk.{l}.attn_k.weight"),
            vec![hidden, kvh * hd],
            v,
        );
        if sliding {
            let v = rng.vec(kvh * hd * hidden, 0.2);
            f32t(
                &mut tensors,
                format!("blk.{l}.attn_v.weight"),
                vec![hidden, kvh * hd],
                v,
            );
        }
        for n in ["attn_q_norm", "attn_k_norm"] {
            let v = near_one(&mut rng, hd);
            f32t(&mut tensors, format!("blk.{l}.{n}.weight"), vec![hd], v);
        }
        let v = rng.vec(hidden * heads * hd, 0.2);
        f32t(
            &mut tensors,
            format!("blk.{l}.attn_output.weight"),
            vec![heads * hd, hidden],
            v,
        );
        for n in [
            "post_attention_norm",
            "ffn_norm",
            "post_ffw_norm",
            "post_ffw_norm_1",
            "pre_ffw_norm_2",
            "post_ffw_norm_2",
        ] {
            let v = near_one(&mut rng, hidden);
            f32t(&mut tensors, format!("blk.{l}.{n}.weight"), vec![hidden], v);
        }
        for (n, dims) in [
            ("ffn_gate", vec![hidden, inter]),
            ("ffn_up", vec![hidden, inter]),
            ("ffn_down", vec![inter, hidden]),
        ] {
            let v = rng.vec(inter * hidden, 0.2);
            f32t(&mut tensors, format!("blk.{l}.{n}.weight"), dims, v);
        }
        let v = rng.vec(experts * hidden, 1.0);
        f32t(
            &mut tensors,
            format!("blk.{l}.ffn_gate_inp.weight"),
            vec![hidden, experts],
            v,
        );
        let v = near_one(&mut rng, hidden);
        f32t(
            &mut tensors,
            format!("blk.{l}.ffn_gate_inp.scale"),
            vec![hidden],
            v,
        );
        let v = rng.vec(experts * 2 * inter_e * hidden, 0.25);
        q8t(
            &mut tensors,
            format!("blk.{l}.ffn_gate_up_exps.weight"),
            vec![hidden, 2 * inter_e, experts],
            v,
        )?;
        let v = rng.vec(experts * hidden * inter_e, 0.25);
        q8t(
            &mut tensors,
            format!("blk.{l}.ffn_down_exps.weight"),
            vec![inter_e, hidden, experts],
            v,
        )?;
        let v = near_one(&mut rng, experts);
        f32t(
            &mut tensors,
            format!("blk.{l}.ffn_down_exps.scale"),
            vec![experts],
            v,
        );
        let v = vec![0.5 + rng.next_weight(0.2).abs()];
        f32t(
            &mut tensors,
            format!("blk.{l}.layer_output_scale.weight"),
            vec![1],
            v,
        );
    }
    let v = near_one(&mut rng, hidden);
    f32t(&mut tensors, "output_norm.weight".into(), vec![hidden], v);

    let a = "gemma4";
    let mut kv = Vec::new();
    let mut n_kv_keys = 0u64;
    gguf_push_kv_str(&mut kv, "general.architecture", a);
    gguf_push_kv_str(&mut kv, "general.name", "nexus-synthetic-gemma4-moe");
    n_kv_keys += 2;
    for (k, v) in [
        ("general.alignment".to_string(), alignment as u32),
        (format!("{a}.block_count"), layers as u32),
        (format!("{a}.context_length"), 512),
        (format!("{a}.embedding_length"), hidden as u32),
        (format!("{a}.feed_forward_length"), inter as u32),
        (format!("{a}.attention.head_count"), heads as u32),
        (format!("{a}.attention.key_length"), hd_glob as u32),
        (format!("{a}.attention.value_length"), hd_glob as u32),
        (format!("{a}.attention.key_length_swa"), hd_swa as u32),
        (format!("{a}.attention.value_length_swa"), hd_swa as u32),
        (format!("{a}.rope.dimension_count"), hd_glob as u32),
        (format!("{a}.rope.dimension_count_swa"), hd_swa as u32),
        (format!("{a}.attention.sliding_window"), window as u32),
        (format!("{a}.attention.shared_kv_layers"), 0),
        (format!("{a}.embedding_length_per_layer_input"), 0),
        (format!("{a}.expert_count"), experts as u32),
        (format!("{a}.expert_used_count"), used as u32),
        (format!("{a}.expert_feed_forward_length"), inter_e as u32),
        ("tokenizer.ggml.bos_token_id".to_string(), 1),
        ("tokenizer.ggml.eos_token_id".to_string(), 2),
    ] {
        gguf_push_kv_u32(&mut kv, &k, v);
        n_kv_keys += 1;
    }
    for (k, v) in [
        (format!("{a}.attention.layer_norm_rms_epsilon"), 1e-6f32),
        (format!("{a}.rope.freq_base"), 1_000_000.0),
        (format!("{a}.rope.freq_base_swa"), 10_000.0),
        (format!("{a}.final_logit_softcapping"), 30.0),
    ] {
        gguf_push_kv_f32(&mut kv, &k, v);
        n_kv_keys += 1;
    }
    // Per-layer arrays: KV-head counts (UINT32 = 4) and the sliding flags (BOOL = 7).
    gguf_push_str(&mut kv, &format!("{a}.attention.head_count_kv"));
    kv.extend_from_slice(&9u32.to_le_bytes());
    kv.extend_from_slice(&4u32.to_le_bytes());
    kv.extend_from_slice(&(layers as u64).to_le_bytes());
    for &sl in &pattern {
        kv.extend_from_slice(&(if sl { kv_swa } else { kv_glob } as u32).to_le_bytes());
    }
    gguf_push_str(&mut kv, &format!("{a}.attention.sliding_window_pattern"));
    kv.extend_from_slice(&9u32.to_le_bytes());
    kv.extend_from_slice(&7u32.to_le_bytes());
    kv.extend_from_slice(&(layers as u64).to_le_bytes());
    kv.extend(pattern.iter().map(|&b| u8::from(b)));
    n_kv_keys += 2;
    gguf_push_kv_str(&mut kv, "tokenizer.ggml.model", "llama");
    gguf_push_kv_str(&mut kv, "tokenizer.ggml.pre", "default");
    gguf_push_kv_bool(&mut kv, "tokenizer.ggml.add_space_prefix", false);
    gguf_push_kv_str_array(&mut kv, "tokenizer.ggml.tokens", &vocab);
    let scores: Vec<f32> = (0..vocab_size).map(|i| -(i as f32) * 0.05).collect();
    gguf_push_kv_f32_array(&mut kv, "tokenizer.ggml.scores", &scores);
    n_kv_keys += 5;
    write_gguf(out_path, alignment, tensors, n_kv_keys, &kv)
}

/// Serialises a GGUF v3 file from its metadata buffer and tensors (aligned data section).
fn write_gguf(
    out_path: &Path,
    alignment: usize,
    tensors: Vec<(String, Vec<u64>, GgmlType, Vec<u8>)>,
    n_kv: u64,
    kv: &[u8],
) -> Result<PathBuf> {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"GGUF");
    buf.extend_from_slice(&3u32.to_le_bytes());
    buf.extend_from_slice(&(tensors.len() as u64).to_le_bytes());
    buf.extend_from_slice(&n_kv.to_le_bytes());
    buf.extend_from_slice(kv);
    let mut rel_offsets = Vec::with_capacity(tensors.len());
    let mut cur_rel = 0u64;
    for (_, _, _, raw) in &tensors {
        cur_rel += (alignment as u64 - (cur_rel % alignment as u64)) % alignment as u64;
        rel_offsets.push(cur_rel);
        cur_rel += raw.len() as u64;
    }
    for ((name, dims, ty, _), &rel_off) in tensors.iter().zip(rel_offsets.iter()) {
        gguf_push_str(&mut buf, name);
        buf.extend_from_slice(&(dims.len() as u32).to_le_bytes());
        for &d in dims {
            buf.extend_from_slice(&d.to_le_bytes());
        }
        buf.extend_from_slice(&ty.id().to_le_bytes());
        buf.extend_from_slice(&rel_off.to_le_bytes());
    }
    let hdr_pad = (alignment - (buf.len() % alignment)) % alignment;
    buf.resize(buf.len() + hdr_pad, 0);
    let data_start = buf.len();
    for ((_, _, _, raw), &rel_off) in tensors.iter().zip(rel_offsets.iter()) {
        let target = data_start + rel_off as usize;
        if buf.len() < target {
            buf.resize(target, 0);
        }
        buf.extend_from_slice(raw);
    }
    fs::write(out_path, buf)?;
    Ok(out_path.to_path_buf())
}

/// Pseudo-random blocks of `ty` that decode to `n` small weights around zero. Test data only: no quantizer is
/// involved, every byte except the block's f16 scales is random.
///
/// # Errors
/// A type other than Q2_K, Q3_K, Q4_K, Q5_K and Q6_K, or a weight count that does not fill whole blocks.
fn random_kquant_blocks(rng: &mut DeterministicRng, ty: GgmlType, n: usize) -> Result<Vec<u8>> {
    // (offset, value) of the f16 fields of one block; the values keep the decoded weights below about 0.5.
    let scales: &[(usize, f32)] = match ty {
        GgmlType::Q2_K => &[(80, 0.002), (82, 0.003)],
        GgmlType::Q3_K => &[(108, 0.001)],
        GgmlType::Q4_K => &[(0, 0.000_2), (2, 0.001_5)],
        // As Q4_K with twice the codes per scale step (BML-13 tests of all three K-quant kernels).
        GgmlType::Q5_K => &[(0, 0.000_1), (2, 0.001_5)],
        GgmlType::Q6_K => &[(208, 0.000_1)],
        other => return fmt_err(format!("no synthetic blocks for {}", other.name())),
    };
    let mut out = vec![0u8; ty.byte_size(n)?];
    for block in out.chunks_exact_mut(ty.byte_size(256)?) {
        block.fill_with(|| (rng.next_u64() >> 56) as u8);
        for &(at, v) in scales {
            block[at..at + 2].copy_from_slice(&f32_to_f16(v).to_le_bytes());
        }
    }
    Ok(out)
}

/// Builds a tiny dense `llama` GGUF that mixes its block types the way llama.cpp does for a low-bit file: about 60 % of
/// the weights in `main`, `attn_output` and `ffn_down` in Q3_K, `attn_v` in Q4_K and the output head in Q6_K (BML-1
/// tests of the in-place rule, `native_weights.rs`). The weights are random, so its answers mean nothing.
///
/// # Errors
/// `main` without a block generator (`random_kquant_blocks` has Q2_K, Q3_K, Q4_K, Q5_K and Q6_K); otherwise
/// only file errors.
pub fn build_synthetic_lowbit_gguf(out_path: &Path, main: GgmlType) -> Result<PathBuf> {
    let mut rng = DeterministicRng::new(0x5EED_B171);
    let vocab = synthetic_vocab();
    // 256 columns is the smallest width a K-quant row can have.
    let (hidden, inter, kv_dim) = (256usize, 512usize, 128usize);
    let mut tensors: Vec<(String, Vec<u64>, GgmlType, Vec<u8>)> = Vec::new();
    let mut matrix = |name: String, cols: usize, rows: usize, ty: GgmlType| -> Result<()> {
        let blocks = random_kquant_blocks(&mut rng, ty, cols * rows)?;
        tensors.push((name, vec![cols as u64, rows as u64], ty, blocks));
        Ok(())
    };
    matrix("token_embd.weight".into(), hidden, vocab.len(), main)?;
    for l in 0..2 {
        for (name, cols, rows, ty) in [
            ("attn_q", hidden, hidden, main),
            ("attn_k", hidden, kv_dim, main),
            ("attn_v", hidden, kv_dim, GgmlType::Q4_K),
            ("attn_output", hidden, hidden, GgmlType::Q3_K),
            ("ffn_gate", hidden, inter, main),
            ("ffn_up", hidden, inter, main),
            ("ffn_down", inter, hidden, GgmlType::Q3_K),
        ] {
            matrix(format!("blk.{l}.{name}.weight"), cols, rows, ty)?;
        }
    }
    matrix("output.weight".into(), hidden, vocab.len(), GgmlType::Q6_K)?;
    let ones = f32_slice_to_le_bytes(&vec![1.0f32; hidden]);
    for name in [
        "blk.0.attn_norm",
        "blk.0.ffn_norm",
        "blk.1.attn_norm",
        "blk.1.ffn_norm",
        "output_norm",
    ] {
        let name = format!("{name}.weight");
        tensors.push((name, vec![hidden as u64], GgmlType::F32, ones.clone()));
    }

    let scores: Vec<f32> = (0..vocab.len()).map(|i| -(i as f32) * 0.05).collect();
    let mut kv = Vec::new();
    gguf_push_kv_str(&mut kv, "general.architecture", "llama");
    for (key, v) in [
        ("general.alignment", 32),
        ("llama.block_count", 2),
        ("llama.embedding_length", hidden as u32),
        ("llama.feed_forward_length", inter as u32),
        ("llama.attention.head_count", 4),
        ("llama.attention.head_count_kv", 2),
        ("llama.context_length", 512),
        ("tokenizer.ggml.bos_token_id", 1),
        ("tokenizer.ggml.eos_token_id", 2),
    ] {
        gguf_push_kv_u32(&mut kv, key, v);
    }
    gguf_push_kv_f32(&mut kv, "llama.attention.layer_norm_rms_epsilon", 1e-5);
    gguf_push_kv_f32(&mut kv, "llama.rope.freq_base", 10_000.0);
    gguf_push_kv_str(&mut kv, "tokenizer.ggml.model", "llama");
    gguf_push_kv_str(&mut kv, "tokenizer.ggml.pre", "default");
    gguf_push_kv_str_array(&mut kv, "tokenizer.ggml.tokens", &vocab);
    gguf_push_kv_f32_array(&mut kv, "tokenizer.ggml.scores", &scores);
    write_gguf(out_path, 32, tensors, 16, &kv)
}

fn build_transformer_gguf(out_path: &Path, packed_moe: bool) -> Result<PathBuf> {
    build_transformer_gguf_as(out_path, packed_moe, "llama")
}

/// Shared builder behind the dense, packed-MoE and variant fixtures. `family` is the GGUF architecture written to
/// the metadata (`llama`, `gemma2`, `granite`, `granitemoe`); the variant families add the tensors and scalars that
/// switch on their runtime features (see [`build_synthetic_variant_gguf`]).
fn build_transformer_gguf_as(out_path: &Path, packed_moe: bool, family: &str) -> Result<PathBuf> {
    let gemma = family == "gemma2" || family == "gemma3";
    let gemma3 = family == "gemma3";
    let qwen2moe = family == "qwen2moe";
    let granite = family.starts_with("granite");
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let mut rng = DeterministicRng::new(0x5EED_7F01);
    let vocab = synthetic_vocab();
    let vocab_size = vocab.len(); // 128
    let hidden = 64usize;
    let n_layers = 2usize;
    let n_heads = 4usize;
    let n_kv_heads = 2usize;
    let head_dim = hidden / n_heads; // 16
    let kv_dim = n_kv_heads * head_dim; // 32
    let inter = 128usize;
    let alignment = 32usize;

    // Prepare tensors: (name, ggml_dims [ne0=cols, ne1=rows], GgmlType, raw_bytes)
    let mut tensors: Vec<(String, Vec<u64>, GgmlType, Vec<u8>)> = Vec::new();

    // Embeddings (F16)
    let emb = rng.vec(vocab_size * hidden, 0.2);
    tensors.push((
        "token_embd.weight".into(),
        vec![hidden as u64, vocab_size as u64],
        GgmlType::F16,
        f32_slice_to_f16_bytes(&emb),
    ));

    for l in 0..n_layers {
        let norm_ones = vec![1.0f32; hidden];
        tensors.push((
            format!("blk.{l}.attn_norm.weight"),
            vec![hidden as u64],
            GgmlType::F32,
            f32_slice_to_le_bytes(&norm_ones),
        ));

        // Qwen-style Q/K per-head norms exercise optional attention roles.
        if (packed_moe && !qwen2moe) || gemma3 {
            let q_norm = vec![0.75f32; head_dim];
            let k_norm = vec![1.25f32; head_dim];
            tensors.push((
                format!("blk.{l}.attn_q_norm.weight"),
                vec![head_dim as u64],
                GgmlType::F32,
                f32_slice_to_le_bytes(&q_norm),
            ));
            tensors.push((
                format!("blk.{l}.attn_k_norm.weight"),
                vec![head_dim as u64],
                GgmlType::F32,
                f32_slice_to_le_bytes(&k_norm),
            ));
        }

        // Attention projections: mix Q4_0 and Q8_0 to test real GGML dequantization!
        let wq = rng.vec(hidden * hidden, 0.15);
        tensors.push((
            format!("blk.{l}.attn_q.weight"),
            vec![hidden as u64, hidden as u64],
            GgmlType::Q4_0,
            quantize_q4_0(&wq)?,
        ));
        let wk = rng.vec(kv_dim * hidden, 0.15);
        tensors.push((
            format!("blk.{l}.attn_k.weight"),
            vec![hidden as u64, kv_dim as u64],
            GgmlType::Q8_0,
            quantize_q8_0(&wk)?,
        ));
        let wv = rng.vec(kv_dim * hidden, 0.15);
        tensors.push((
            format!("blk.{l}.attn_v.weight"),
            vec![hidden as u64, kv_dim as u64],
            GgmlType::Q8_0,
            quantize_q8_0(&wv)?,
        ));
        let wo = rng.vec(hidden * hidden, 0.15);
        tensors.push((
            format!("blk.{l}.attn_output.weight"),
            vec![hidden as u64, hidden as u64],
            GgmlType::Q4_0,
            quantize_q4_0(&wo)?,
        ));

        if gemma {
            // Gemma 2 sandwich norms (post-attention and post-FFN RMSNorm), non-trivial weights.
            let post = rng
                .vec(hidden, 0.3)
                .iter()
                .map(|x| 1.0 + x)
                .collect::<Vec<f32>>();
            tensors.push((
                format!("blk.{l}.post_attention_norm.weight"),
                vec![hidden as u64],
                GgmlType::F32,
                f32_slice_to_le_bytes(&post),
            ));
            let post = rng
                .vec(hidden, 0.3)
                .iter()
                .map(|x| 1.0 + x)
                .collect::<Vec<f32>>();
            tensors.push((
                format!("blk.{l}.post_ffw_norm.weight"),
                vec![hidden as u64],
                GgmlType::F32,
                f32_slice_to_le_bytes(&post),
            ));
        }
        tensors.push((
            format!("blk.{l}.ffn_norm.weight"),
            vec![hidden as u64],
            GgmlType::F32,
            f32_slice_to_le_bytes(&norm_ones),
        ));
        if packed_moe {
            let experts = 3usize;
            let router = rng.vec(experts * hidden, 0.15);
            tensors.push((
                format!("blk.{l}.ffn_gate_inp.weight"),
                vec![hidden as u64, experts as u64],
                GgmlType::F32,
                f32_slice_to_le_bytes(&router),
            ));
            let gate = rng.vec(experts * inter * hidden, 0.15);
            tensors.push((
                format!("blk.{l}.ffn_gate_exps.weight"),
                vec![hidden as u64, inter as u64, experts as u64],
                GgmlType::Q4_0,
                quantize_q4_0(&gate)?,
            ));
            let up = rng.vec(experts * inter * hidden, 0.15);
            tensors.push((
                format!("blk.{l}.ffn_up_exps.weight"),
                vec![hidden as u64, inter as u64, experts as u64],
                GgmlType::Q8_0,
                quantize_q8_0(&up)?,
            ));
            let down = rng.vec(experts * hidden * inter, 0.15);
            tensors.push((
                format!("blk.{l}.ffn_down_exps.weight"),
                vec![inter as u64, hidden as u64, experts as u64],
                GgmlType::Q4_0,
                quantize_q4_0(&down)?,
            ));
            if qwen2moe {
                // Qwen2-MoE shared expert (SwiGLU) and its sigmoid gate vector.
                for (name, rows, cols) in [
                    ("ffn_gate_shexp", inter, hidden),
                    ("ffn_up_shexp", inter, hidden),
                    ("ffn_down_shexp", hidden, inter),
                ] {
                    let w = rng.vec(rows * cols, 0.15);
                    tensors.push((
                        format!("blk.{l}.{name}.weight"),
                        vec![cols as u64, rows as u64],
                        GgmlType::F32,
                        f32_slice_to_le_bytes(&w),
                    ));
                }
                let g = rng.vec(hidden, 0.3);
                tensors.push((
                    format!("blk.{l}.ffn_gate_inp_shexp.weight"),
                    vec![hidden as u64],
                    GgmlType::F32,
                    f32_slice_to_le_bytes(&g),
                ));
            }
        } else {
            let w_gate = rng.vec(inter * hidden, 0.15);
            tensors.push((
                format!("blk.{l}.ffn_gate.weight"),
                vec![hidden as u64, inter as u64],
                GgmlType::Q4_0,
                quantize_q4_0(&w_gate)?,
            ));
            let w_up = rng.vec(inter * hidden, 0.15);
            tensors.push((
                format!("blk.{l}.ffn_up.weight"),
                vec![hidden as u64, inter as u64],
                GgmlType::Q8_0,
                quantize_q8_0(&w_up)?,
            ));
            let w_down = rng.vec(hidden * inter, 0.15);
            tensors.push((
                format!("blk.{l}.ffn_down.weight"),
                vec![inter as u64, hidden as u64],
                GgmlType::Q4_0,
                quantize_q4_0(&w_down)?,
            ));
        }
    }

    let final_norm = vec![1.0f32; hidden];
    tensors.push((
        "output_norm.weight".into(),
        vec![hidden as u64],
        GgmlType::F32,
        f32_slice_to_le_bytes(&final_norm),
    ));
    let lm_head = rng.vec(vocab_size * hidden, 0.2);
    tensors.push((
        "output.weight".into(),
        vec![hidden as u64, vocab_size as u64],
        GgmlType::Q8_0,
        quantize_q8_0(&lm_head)?,
    ));

    let scores: Vec<f32> = (0..vocab_size).map(|i| -(i as f32) * 0.05).collect();

    // Metadata goes to its own buffer first so its entry count is known when the header is written.
    let mut kv = Vec::new();

    gguf_push_kv_str(&mut kv, "general.architecture", family);
    gguf_push_kv_str(&mut kv, "general.name", "nexus-synthetic-transformer");
    gguf_push_kv_u32(&mut kv, "general.alignment", alignment as u32);
    gguf_push_kv_u32(&mut kv, &format!("{family}.block_count"), n_layers as u32);
    gguf_push_kv_u32(
        &mut kv,
        &format!("{family}.embedding_length"),
        hidden as u32,
    );
    gguf_push_kv_u32(
        &mut kv,
        &format!("{family}.feed_forward_length"),
        inter as u32,
    );
    if packed_moe {
        gguf_push_kv_u32(&mut kv, &format!("{family}.expert_count"), 3);
        gguf_push_kv_u32(&mut kv, &format!("{family}.expert_used_count"), 2);
    }
    gguf_push_kv_u32(
        &mut kv,
        &format!("{family}.attention.head_count"),
        n_heads as u32,
    );
    gguf_push_kv_u32(
        &mut kv,
        &format!("{family}.attention.head_count_kv"),
        n_kv_heads as u32,
    );
    gguf_push_kv_u32(&mut kv, &format!("{family}.context_length"), 512);
    gguf_push_kv_f32(
        &mut kv,
        &format!("{family}.attention.layer_norm_rms_epsilon"),
        1e-5,
    );
    gguf_push_kv_f32(&mut kv, &format!("{family}.rope.freq_base"), 10_000.0);
    gguf_push_kv_str(&mut kv, "tokenizer.ggml.model", "llama");
    gguf_push_kv_str(&mut kv, "tokenizer.ggml.pre", "default");
    gguf_push_kv_bool(&mut kv, "tokenizer.ggml.add_space_prefix", false);
    gguf_push_kv_str_array(&mut kv, "tokenizer.ggml.tokens", &vocab);
    gguf_push_kv_f32_array(&mut kv, "tokenizer.ggml.scores", &scores);
    gguf_push_kv_u32(&mut kv, "tokenizer.ggml.bos_token_id", 1);
    gguf_push_kv_u32(&mut kv, "tokenizer.ggml.eos_token_id", 2);
    gguf_push_kv_str(
        &mut kv,
        "tokenizer.chat_template",
        "{{ if .System }}System: {{ .System }}\n{{ end }}User: {{ .Prompt }}\nAssistant:",
    );

    let mut n_kv = KV_COUNT_BASE + if packed_moe { 2 } else { 0 };
    if gemma && !gemma3 {
        gguf_push_kv_f32(&mut kv, "gemma2.attn_logit_softcapping", 3.0);
        gguf_push_kv_f32(&mut kv, "gemma2.final_logit_softcapping", 4.0);
        gguf_push_kv_u32(&mut kv, "gemma2.attention.sliding_window", 2);
        n_kv += 3;
    }
    if gemma3 {
        gguf_push_kv_u32(&mut kv, "gemma3.attention.sliding_window", 2);
        gguf_push_kv_u32(&mut kv, "gemma3.attention.sliding_window_pattern", 2);
        gguf_push_kv_str(&mut kv, "gemma3.rope.scaling.type", "linear");
        gguf_push_kv_f32(&mut kv, "gemma3.rope.scaling.factor", 2.0);
        n_kv += 4;
    }
    if granite {
        gguf_push_kv_f32(&mut kv, &format!("{family}.embedding_scale"), 1.5);
        gguf_push_kv_f32(&mut kv, &format!("{family}.attention.scale"), 0.2);
        gguf_push_kv_f32(&mut kv, &format!("{family}.residual_scale"), 0.5);
        gguf_push_kv_f32(&mut kv, &format!("{family}.logit_scale"), 2.0);
        n_kv += 4;
    }
    let mut buf = Vec::new();
    buf.extend_from_slice(b"GGUF");
    buf.extend_from_slice(&3u32.to_le_bytes()); // v3
    buf.extend_from_slice(&(tensors.len() as u64).to_le_bytes());
    buf.extend_from_slice(&(n_kv as u64).to_le_bytes());
    buf.extend_from_slice(&kv);

    // Compute aligned relative tensor offsets.
    let mut rel_offsets = Vec::with_capacity(tensors.len());
    let mut cur_rel = 0u64;
    for (_, _, _, raw) in &tensors {
        let pad = (alignment as u64 - (cur_rel % alignment as u64)) % alignment as u64;
        cur_rel += pad;
        rel_offsets.push(cur_rel);
        cur_rel += raw.len() as u64;
    }

    for ((name, dims, ty, _), &rel_off) in tensors.iter().zip(rel_offsets.iter()) {
        gguf_push_str(&mut buf, name);
        buf.extend_from_slice(&(dims.len() as u32).to_le_bytes());
        for &d in dims {
            buf.extend_from_slice(&d.to_le_bytes());
        }
        buf.extend_from_slice(&ty.id().to_le_bytes());
        buf.extend_from_slice(&rel_off.to_le_bytes());
    }

    // Align header end to `alignment`.
    let hdr_pad = (alignment - (buf.len() % alignment)) % alignment;
    buf.resize(buf.len() + hdr_pad, 0);
    let data_start = buf.len();

    for ((_, _, _, raw), &rel_off) in tensors.iter().zip(rel_offsets.iter()) {
        let target = data_start + rel_off as usize;
        if buf.len() < target {
            buf.resize(target, 0);
        }
        buf.extend_from_slice(raw);
    }

    fs::write(out_path, buf)?;
    Ok(out_path.to_path_buf())
}

/// Builds a synthetic Mixtral-style Sparse MoE HuggingFace checkpoint directory
/// (`model.safetensors`, `config.json`, `tokenizer.json`) with 2 layers,
/// `hidden=64`, `heads=4`, `kv_heads=2`, `num_experts=4`, `top_k=2`, `intermediate=64`.
pub fn build_synthetic_moe_safetensors(out_dir: &Path) -> Result<PathBuf> {
    fs::create_dir_all(out_dir)?;
    let mut rng = DeterministicRng::new(0x5EED_A0E2);
    let vocab = synthetic_vocab();
    let vocab_size = vocab.len();
    let hidden = 64usize;
    let n_layers = 2usize;
    let n_heads = 4usize;
    let n_kv_heads = 2usize;
    let head_dim = hidden / n_heads;
    let kv_dim = n_kv_heads * head_dim;
    let inter = 64usize;
    let n_experts = 4usize;
    let top_k = 2usize;

    let mut owned: Vec<(String, &'static str, Vec<usize>, Vec<u8>)> = Vec::new();
    owned.push((
        "model.embed_tokens.weight".into(),
        "F16",
        vec![vocab_size, hidden],
        f32_slice_to_f16_bytes(&rng.vec(vocab_size * hidden, 0.2)),
    ));

    for l in 0..n_layers {
        let ones = f32_slice_to_le_bytes(&vec![1.0f32; hidden]);
        owned.push((
            format!("model.layers.{l}.input_layernorm.weight"),
            "F32",
            vec![hidden],
            ones.clone(),
        ));
        owned.push((
            format!("model.layers.{l}.self_attn.q_proj.weight"),
            "F32",
            vec![hidden, hidden],
            f32_slice_to_le_bytes(&rng.vec(hidden * hidden, 0.15)),
        ));
        owned.push((
            format!("model.layers.{l}.self_attn.k_proj.weight"),
            "F32",
            vec![kv_dim, hidden],
            f32_slice_to_le_bytes(&rng.vec(kv_dim * hidden, 0.15)),
        ));
        owned.push((
            format!("model.layers.{l}.self_attn.v_proj.weight"),
            "F32",
            vec![kv_dim, hidden],
            f32_slice_to_le_bytes(&rng.vec(kv_dim * hidden, 0.15)),
        ));
        owned.push((
            format!("model.layers.{l}.self_attn.o_proj.weight"),
            "F32",
            vec![hidden, hidden],
            f32_slice_to_le_bytes(&rng.vec(hidden * hidden, 0.15)),
        ));
        owned.push((
            format!("model.layers.{l}.post_attention_layernorm.weight"),
            "F32",
            vec![hidden],
            ones,
        ));
        owned.push((
            format!("model.layers.{l}.block_sparse_moe.gate.weight"),
            "F32",
            vec![n_experts, hidden],
            f32_slice_to_le_bytes(&rng.vec(n_experts * hidden, 0.25)),
        ));
        for e in 0..n_experts {
            owned.push((
                format!("model.layers.{l}.block_sparse_moe.experts.{e}.w1.weight"),
                "F32",
                vec![inter, hidden],
                f32_slice_to_le_bytes(&rng.vec(inter * hidden, 0.15)),
            ));
            owned.push((
                format!("model.layers.{l}.block_sparse_moe.experts.{e}.w3.weight"),
                "F32",
                vec![inter, hidden],
                f32_slice_to_le_bytes(&rng.vec(inter * hidden, 0.15)),
            ));
            owned.push((
                format!("model.layers.{l}.block_sparse_moe.experts.{e}.w2.weight"),
                "F32",
                vec![hidden, inter],
                f32_slice_to_le_bytes(&rng.vec(hidden * inter, 0.15)),
            ));
        }
    }

    owned.push((
        "model.norm.weight".into(),
        "F32",
        vec![hidden],
        f32_slice_to_le_bytes(&vec![1.0f32; hidden]),
    ));
    owned.push((
        "lm_head.weight".into(),
        "F16",
        vec![vocab_size, hidden],
        f32_slice_to_f16_bytes(&rng.vec(vocab_size * hidden, 0.2)),
    ));

    let mut meta = BTreeMap::new();
    meta.insert("architecture".to_string(), "mixtral".to_string());
    let st_path = out_dir.join("model.safetensors");
    write_safetensors_owned(&st_path, &meta, &owned)?;

    let config = serde_json::json!({
        "model_type": "mixtral",
        "vocab_size": vocab_size,
        "hidden_size": hidden,
        "num_hidden_layers": n_layers,
        "num_attention_heads": n_heads,
        "num_key_value_heads": n_kv_heads,
        "intermediate_size": inter,
        "num_local_experts": n_experts,
        "num_experts_per_tok": top_k,
        "max_position_embeddings": 512,
        "rms_norm_eps": 1e-5,
        "rope_theta": 10000.0,
        "bos_token_id": 1,
        "eos_token_id": 2,
        "tie_word_embeddings": false
    });
    fs::write(
        out_dir.join("config.json"),
        serde_json::to_string_pretty(&config)?,
    )?;
    fs::write(
        out_dir.join("tokenizer.json"),
        serde_json::to_string_pretty(&synthetic_tokenizer_json(&vocab))?,
    )?;
    Ok(out_dir.to_path_buf())
}

fn write_safetensors_owned(
    path: &Path,
    metadata: &BTreeMap<String, String>,
    tensors: &[(String, &'static str, Vec<usize>, Vec<u8>)],
) -> Result<()> {
    let borrowed: Vec<(&str, &str, Vec<usize>, Vec<u8>)> = tensors
        .iter()
        .map(|(n, d, s, b)| (n.as_str(), *d, s.clone(), b.clone()))
        .collect();
    write_safetensors_file(path, metadata, &borrowed)
}

/// Builds a synthetic Mamba SSM HuggingFace checkpoint directory
/// (`model.safetensors`, `config.json`, `tokenizer.json`) with 2 Mamba layers
/// (`hidden=64`, `d_inner=128`, `d_conv=4`, `d_state=16`, `dt_rank=8`, `vocab=128`).
pub fn build_synthetic_mamba_safetensors(out_dir: &Path) -> Result<PathBuf> {
    fs::create_dir_all(out_dir)?;
    let mut rng = DeterministicRng::new(0x5EED_AAA3);
    let vocab = synthetic_vocab();
    let vocab_size = vocab.len();
    let hidden = 64usize;
    let n_layers = 2usize;
    let d_inner = 128usize;
    let d_conv = 4usize;
    let d_state = 16usize;
    let dt_rank = 8usize;

    let mut owned: Vec<(String, &'static str, Vec<usize>, Vec<u8>)> = Vec::new();
    owned.push((
        "backbone.embeddings.weight".into(),
        "F16",
        vec![vocab_size, hidden],
        f32_slice_to_f16_bytes(&rng.vec(vocab_size * hidden, 0.2)),
    ));

    for l in 0..n_layers {
        push_mamba_layer_tensors(
            &mut owned,
            &mut rng,
            &format!("backbone.layers.{l}"),
            "norm",
            "mixer",
            hidden,
            d_inner,
            d_conv,
            d_state,
            dt_rank,
        );
    }

    owned.push((
        "backbone.norm_f.weight".into(),
        "F32",
        vec![hidden],
        f32_slice_to_le_bytes(&vec![1.0f32; hidden]),
    ));
    owned.push((
        "lm_head.weight".into(),
        "F16",
        vec![vocab_size, hidden],
        f32_slice_to_f16_bytes(&rng.vec(vocab_size * hidden, 0.2)),
    ));

    let mut meta = BTreeMap::new();
    meta.insert("architecture".to_string(), "mamba".to_string());
    write_safetensors_owned(&out_dir.join("model.safetensors"), &meta, &owned)?;

    let config = serde_json::json!({
        "model_type": "mamba",
        "vocab_size": vocab_size,
        "hidden_size": hidden,
        "num_hidden_layers": n_layers,
        "intermediate_size": d_inner,
        "conv_kernel": d_conv,
        "state_size": d_state,
        "time_step_rank": dt_rank,
        "max_position_embeddings": 2048,
        "rms_norm_eps": 1e-5,
        "bos_token_id": 1,
        "eos_token_id": 2,
        "tie_word_embeddings": false
    });
    fs::write(
        out_dir.join("config.json"),
        serde_json::to_string_pretty(&config)?,
    )?;
    fs::write(
        out_dir.join("tokenizer.json"),
        serde_json::to_string_pretty(&synthetic_tokenizer_json(&vocab))?,
    )?;
    Ok(out_dir.to_path_buf())
}

/// Builds a synthetic Jamba-style Hybrid Attention + Mamba/SSM checkpoint directory
/// (`model.safetensors`, `config.json`, `tokenizer.json`):
/// - Layer 0: GQA Attention + SwiGLU MLP (`LayerKind::AttentionMlp`)
/// - Layer 1: Mamba Selective State-Space Model (`LayerKind::MambaSsm`)
pub fn build_synthetic_hybrid_safetensors(out_dir: &Path) -> Result<PathBuf> {
    fs::create_dir_all(out_dir)?;
    let mut rng = DeterministicRng::new(0x5EED_B1D4);
    let vocab = synthetic_vocab();
    let vocab_size = vocab.len();
    let hidden = 64usize;
    let n_heads = 4usize;
    let n_kv_heads = 2usize;
    let head_dim = hidden / n_heads;
    let kv_dim = n_kv_heads * head_dim;
    let inter = 128usize;
    let d_inner = 128usize;
    let d_conv = 4usize;
    let d_state = 16usize;
    let dt_rank = 8usize;

    let mut owned: Vec<(String, &'static str, Vec<usize>, Vec<u8>)> = Vec::new();
    owned.push((
        "model.embed_tokens.weight".into(),
        "F16",
        vec![vocab_size, hidden],
        f32_slice_to_f16_bytes(&rng.vec(vocab_size * hidden, 0.2)),
    ));

    // Layer 0: Dense GQA Attention + SwiGLU MLP
    let ones = f32_slice_to_le_bytes(&vec![1.0f32; hidden]);
    owned.push((
        "model.layers.0.input_layernorm.weight".into(),
        "F32",
        vec![hidden],
        ones.clone(),
    ));
    owned.push((
        "model.layers.0.self_attn.q_proj.weight".into(),
        "F32",
        vec![hidden, hidden],
        f32_slice_to_le_bytes(&rng.vec(hidden * hidden, 0.15)),
    ));
    owned.push((
        "model.layers.0.self_attn.k_proj.weight".into(),
        "F32",
        vec![kv_dim, hidden],
        f32_slice_to_le_bytes(&rng.vec(kv_dim * hidden, 0.15)),
    ));
    owned.push((
        "model.layers.0.self_attn.v_proj.weight".into(),
        "F32",
        vec![kv_dim, hidden],
        f32_slice_to_le_bytes(&rng.vec(kv_dim * hidden, 0.15)),
    ));
    owned.push((
        "model.layers.0.self_attn.o_proj.weight".into(),
        "F32",
        vec![hidden, hidden],
        f32_slice_to_le_bytes(&rng.vec(hidden * hidden, 0.15)),
    ));
    owned.push((
        "model.layers.0.post_attention_layernorm.weight".into(),
        "F32",
        vec![hidden],
        ones,
    ));
    owned.push((
        "model.layers.0.mlp.gate_proj.weight".into(),
        "F32",
        vec![inter, hidden],
        f32_slice_to_le_bytes(&rng.vec(inter * hidden, 0.15)),
    ));
    owned.push((
        "model.layers.0.mlp.up_proj.weight".into(),
        "F32",
        vec![inter, hidden],
        f32_slice_to_le_bytes(&rng.vec(inter * hidden, 0.15)),
    ));
    owned.push((
        "model.layers.0.mlp.down_proj.weight".into(),
        "F32",
        vec![hidden, inter],
        f32_slice_to_le_bytes(&rng.vec(hidden * inter, 0.15)),
    ));

    // Layer 1: Mamba SSM
    push_mamba_layer_tensors(
        &mut owned,
        &mut rng,
        "model.layers.1",
        "input_layernorm",
        "mamba",
        hidden,
        d_inner,
        d_conv,
        d_state,
        dt_rank,
    );

    owned.push((
        "model.norm.weight".into(),
        "F32",
        vec![hidden],
        f32_slice_to_le_bytes(&vec![1.0f32; hidden]),
    ));
    owned.push((
        "lm_head.weight".into(),
        "F16",
        vec![vocab_size, hidden],
        f32_slice_to_f16_bytes(&rng.vec(vocab_size * hidden, 0.2)),
    ));

    let mut meta = BTreeMap::new();
    meta.insert("architecture".to_string(), "jamba".to_string());
    write_safetensors_owned(&out_dir.join("model.safetensors"), &meta, &owned)?;

    let config = serde_json::json!({
        "model_type": "jamba",
        "vocab_size": vocab_size,
        "hidden_size": hidden,
        "num_hidden_layers": 2,
        "num_attention_heads": n_heads,
        "num_key_value_heads": n_kv_heads,
        "intermediate_size": inter,
        "mamba_d_inner": d_inner,
        "mamba_d_conv": d_conv,
        "mamba_d_state": d_state,
        "mamba_dt_rank": dt_rank,
        "max_position_embeddings": 2048,
        "rms_norm_eps": 1e-5,
        "rope_theta": 10000.0,
        "bos_token_id": 1,
        "eos_token_id": 2,
        "tie_word_embeddings": false
    });
    fs::write(
        out_dir.join("config.json"),
        serde_json::to_string_pretty(&config)?,
    )?;
    fs::write(
        out_dir.join("tokenizer.json"),
        serde_json::to_string_pretty(&synthetic_tokenizer_json(&vocab))?,
    )?;
    Ok(out_dir.to_path_buf())
}

#[allow(clippy::too_many_arguments)]
fn push_mamba_layer_tensors(
    owned: &mut Vec<(String, &'static str, Vec<usize>, Vec<u8>)>,
    rng: &mut DeterministicRng,
    layer_prefix: &str,
    norm_sub: &str,
    ssm_sub: &str,
    hidden: usize,
    d_inner: usize,
    d_conv: usize,
    d_state: usize,
    dt_rank: usize,
) {
    owned.push((
        format!("{layer_prefix}.{norm_sub}.weight"),
        "F32",
        vec![hidden],
        f32_slice_to_le_bytes(&vec![1.0f32; hidden]),
    ));
    // in_proj projects hidden -> 2 * d_inner (x and z branches)
    owned.push((
        format!("{layer_prefix}.{ssm_sub}.in_proj.weight"),
        "F32",
        vec![2 * d_inner, hidden],
        f32_slice_to_le_bytes(&rng.vec(2 * d_inner * hidden, 0.15)),
    ));
    owned.push((
        format!("{layer_prefix}.{ssm_sub}.conv1d.weight"),
        "F32",
        vec![d_inner, d_conv],
        f32_slice_to_le_bytes(&rng.vec(d_inner * d_conv, 0.25)),
    ));
    owned.push((
        format!("{layer_prefix}.{ssm_sub}.conv1d.bias"),
        "F32",
        vec![d_inner],
        f32_slice_to_le_bytes(&vec![0.0f32; d_inner]),
    ));
    owned.push((
        format!("{layer_prefix}.{ssm_sub}.x_proj.weight"),
        "F32",
        vec![dt_rank + 2 * d_state, d_inner],
        f32_slice_to_le_bytes(&rng.vec((dt_rank + 2 * d_state) * d_inner, 0.15)),
    ));
    owned.push((
        format!("{layer_prefix}.{ssm_sub}.dt_proj.weight"),
        "F32",
        vec![d_inner, dt_rank],
        f32_slice_to_le_bytes(&rng.vec(d_inner * dt_rank, 0.15)),
    ));
    owned.push((
        format!("{layer_prefix}.{ssm_sub}.dt_proj.bias"),
        "F32",
        vec![d_inner],
        f32_slice_to_le_bytes(&vec![-1.0f32; d_inner]),
    ));
    // A_log initialized near log(1..d_state) so A = -exp(A_log) has stable negative eigenvalues
    let mut a_log = Vec::with_capacity(d_inner * d_state);
    for _ in 0..d_inner {
        for n in 0..d_state {
            a_log.push(((n + 1) as f32).ln());
        }
    }
    owned.push((
        format!("{layer_prefix}.{ssm_sub}.A_log"),
        "F32",
        vec![d_inner, d_state],
        f32_slice_to_le_bytes(&a_log),
    ));
    owned.push((
        format!("{layer_prefix}.{ssm_sub}.D"),
        "F32",
        vec![d_inner],
        f32_slice_to_le_bytes(&vec![1.0f32; d_inner]),
    ));
    owned.push((
        format!("{layer_prefix}.{ssm_sub}.out_proj.weight"),
        "F32",
        vec![hidden, d_inner],
        f32_slice_to_le_bytes(&rng.vec(hidden * d_inner, 0.15)),
    ));
}

/// Builds a complete, valid local Ollama model store under `out_dir`:
/// - `blobs/sha256-<real_sha256>` for GGUF model, template, system prompt, and params JSON
/// - `manifests/registry.ollama.ai/library/nexus-tiny/latest` OCI manifest JSON
///
/// All SHA-256 digests are real (`FIPS 180-4`) so `--verify-digest` passes.
pub fn build_synthetic_ollama_store(out_dir: &Path) -> Result<OllamaModelEntry> {
    let blobs_dir = out_dir.join("blobs");
    let manifest_dir = out_dir
        .join("manifests")
        .join("registry.ollama.ai")
        .join("library")
        .join("nexus-tiny");
    fs::create_dir_all(&blobs_dir)?;
    fs::create_dir_all(&manifest_dir)?;

    let tmp_gguf = out_dir.join("_tmp_synth.gguf");
    build_synthetic_transformer_gguf(&tmp_gguf)?;
    let gguf_bytes = fs::read(&tmp_gguf)?;
    let _ = fs::remove_file(&tmp_gguf);

    let write_blob = |bytes: &[u8]| -> Result<(String, u64)> {
        let hex_digest = hex::encode(Sha256::digest(bytes));
        let blob_path = blobs_dir.join(format!("sha256-{hex_digest}"));
        fs::write(&blob_path, bytes)?;
        Ok((format!("sha256:{hex_digest}"), bytes.len() as u64))
    };

    let (model_digest, model_size) = write_blob(&gguf_bytes)?;
    let tpl_bytes =
        b"{{ if .System }}System: {{ .System }}\n{{ end }}User: {{ .Prompt }}\nAssistant:";
    let (tpl_digest, tpl_size) = write_blob(tpl_bytes)?;
    let sys_bytes = b"You are NEXUS Engine synthetic assistant.";
    let (sys_digest, sys_size) = write_blob(sys_bytes)?;
    let params_bytes = br#"{"temperature": 0.7, "top_p": 0.9, "num_ctx": 512, "stop": ["<|synthetic_end|>", "<|synthetic_turn|>"]}"#;
    let (params_digest, params_size) = write_blob(params_bytes)?;

    let manifest_json = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "layers": [
            { "mediaType": MEDIA_TYPE_MODEL, "digest": model_digest, "size": model_size },
            { "mediaType": MEDIA_TYPE_TEMPLATE, "digest": tpl_digest, "size": tpl_size },
            { "mediaType": MEDIA_TYPE_SYSTEM, "digest": sys_digest, "size": sys_size },
            { "mediaType": MEDIA_TYPE_PARAMS, "digest": params_digest, "size": params_size }
        ]
    });
    let manifest_path = manifest_dir.join("latest");
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest_json)?,
    )?;

    parse_ollama_manifest(out_dir, &manifest_path, "nexus-tiny", "latest")
}
