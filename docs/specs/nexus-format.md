# `.nexus` v1 Binary Model Container Specification

**Feature ID:** F-22 (native `.nexus` format and compiler)

**Status:** Implemented (`crates/nexus-ollama`, `crates/nexus-ternary-kernels`)
**Version:** `1` (`NEXUS_FORMAT_VERSION = 1`)
**Magic:** `NEXUS\x00\x01\x00` (8 bytes: `0x4E 0x45 0x58 0x55 0x53 0x00 0x01 0x00`)
**Byte Order:** Little-Endian across all binary headers and tensor payloads
**Payload Alignment:** `64` bytes (CPU cache-line and AVX2/AVX-512 SIMD aligned)

> **Validation and safety notice:** This document describes the v1 layout and
> design goals, not blanket model-family support. The reader verifies the
> manifest hash, not tensor-payload authenticity. The current writer can
> overwrite an existing target and does not atomically publish it. Use a new,
> separate output path and keep backups. See the [validation audit](../reports/20261120-validation-audit.md)
> and [source follow-up](../reports/20261120-deep-source-followup.md).

---

## 1. Design Goals

The `.nexus` v1 binary container is the unified Track 2 execution format for NEXUS Engine. It compiles heterogeneous model sources—local Ollama OCI stores (`~/.ollama/models`), standalone GGUF v2/v3 binaries, and single or sharded HuggingFace `.safetensors` checkpoints—into a single `memmap2`-mappable file with a SHA-256-checked manifest (not a payload signature), with the following design goals:

1. **Multi-Architecture Native Execution**: Dense Transformers (`llama`, `qwen2`, `mistral`, `gemma`, `phi3`), Sparse Mixture-of-Experts (`mixtral`, `deepseek`, `qwen2_moe`), Selective State-Space Models (`mamba`, `mamba2`), and Hybrid Attention + SSM graphs (`jamba`).
2. **Mixed-Precision / Sensitive-Layer Preservation**: Bulk 2D linear projections can be packed into 1.58-bit grouped ternary (`Ternary2BitGrouped`) while embeddings, RMSNorm vectors, `lm_head`, MoE router gates, biases, and SSM state/conv/time-step parameters (`a_log`, `d_skip`, `conv1d`, `dt_proj`, `x_proj`) remain in `F16`/`F32`.
3. **Zero-Copy Streaming Execution**: Every tensor begins on a 64-byte boundary so `memmap2` slices can be passed directly into AVX2/NEON SIMD matvec kernels without intermediate heap allocation.
4. **Embedded Tokenizer & Honest Telemetry**: Vocabulary, BPE merges, SentencePiece scores, chat templates, hardware residency hints, and real per-layer cosine similarity / MSE conversion metrics are bundled inside the integrity-protected manifest.

---

## 2. File Layout Overview

```text
+-----------------------------------------------------------------------+ offset 0
| 64-byte Binary Header (NexusHeader)                                   |
+-----------------------------------------------------------------------+ offset 64 (manifest_offset)
| UTF-8 JSON Manifest (NexusManifest, manifest_len bytes, <= 64 MiB)    |
+-----------------------------------------------------------------------+ offset 64 + manifest_len
| Zero-fill Alignment Padding (0..63 bytes -> next 64-byte boundary)    |
+-----------------------------------------------------------------------+ offset payload_offset (% 64 == 0)
| Tensor 0 Payload (64-byte aligned start)                              |
| Zero-fill Padding -> 64-byte boundary                                 |
| Tensor 1 Payload (64-byte aligned start)                              |
| ...                                                                   |
| Tensor N-1 Payload                                                    |
+-----------------------------------------------------------------------+ EOF (payload_offset + payload_len)
```

---

## 3. Binary Header (`NexusHeader`, 64 Bytes)

All integer fields are **little-endian**.

| Byte Range | Size | Field | Type | Description |
| --- | --- | --- | --- | --- |
| `0..8` | 8 | `magic` | `[u8; 8]` | Must equal `b"NEXUS\x00\x01\x00"`. |
| `8..10` | 2 | `flags` | `u16` | Feature bitmask (see §3.1). |
| `10..12` | 2 | `alignment` | `u16` | Payload alignment in bytes. Must be a non-zero power of two (`64` in v1). |
| `12..16` | 4 | `manifest_offset` | `u32` | Absolute byte offset of UTF-8 JSON manifest (`64` in v1). |
| `16..20` | 4 | `manifest_len` | `u32` | Exact byte length of JSON manifest (`1 <= manifest_len <= 67,108,864`). |
| `20..24` | 4 | `payload_offset` | `u32` | Absolute byte offset of payload section (`align_up(manifest_offset + manifest_len, alignment)`). |
| `24..32` | 8 | `payload_len` | `u64` | Total byte length of aligned tensor payload section (supports multi-terabyte models). |
| `32..64` | 32 | `manifest_sha256` | `[u8; 32]` | Full FIPS 180-4 SHA-256 digest of bytes `[manifest_offset .. manifest_offset + manifest_len]`. |

### 3.1 Header Flag Bitmask

| Bit | Mask | Constant | Meaning |
| --- | --- | --- | --- |
| 0 | `0x0001` | `FLAG_HAS_TOKENIZER` | Embedded tokenizer contains a non-empty vocabulary. |
| 1 | `0x0002` | `FLAG_HAS_MOE` | Model contains one or more Sparse MoE layers. |
| 2 | `0x0004` | `FLAG_HAS_SSM` | Model contains one or more Mamba/SSM layers. |
| 3 | `0x0008` | `FLAG_HAS_TERNARY` | Payload contains at least one `Ternary2BitGrouped` tensor. |
| 4..15 | — | Reserved | Must be `0` in v1. |

---

## 4. JSON Manifest Schema (`NexusManifest`)

The UTF-8 JSON object located at `[manifest_offset .. manifest_offset + manifest_len]` is cryptographically bound to `header.manifest_sha256`. Readers **must** verify the SHA-256 digest before parsing JSON.

### Top-Level Fields

```json
{
  "format_version": 1,
  "source": {
    "format": "ollama | gguf | safetensors",
    "origin": "nexus-tiny:latest",
    "digest": "sha256:<64 lowercase hex>",
    "quant_policy": "ternary-hybrid | ternary-all | q8_0 | q4_0 | f16"
  },
  "architecture": {
    "kind": "dense_transformer | sparse_moe | mamba_ssm | hybrid_attention_ssm",
    "family": "llama | qwen2 | mistral | gemma | phi3 | mixtral | deepseek | qwen2_moe | mamba | mamba2 | jamba",
    "vocab_size": 128,
    "hidden_size": 64,
    "num_layers": 2,
    "num_attention_heads": 4,
    "num_kv_heads": 2,
    "head_dim": 16,
    "intermediate_size": 128,
    "max_seq_len": 512,
    "rms_norm_eps": 1e-5,
    "rope_theta": 10000.0,
    "rope_interleaved": true,
    "tie_word_embeddings": false,
    "num_experts": null,
    "num_experts_per_tok": null,
    "ssm_d_inner": null,
    "ssm_d_conv": null,
    "ssm_d_state": null,
    "ssm_dt_rank": null
  },
  "layers": [ /* Vec<LayerDescriptor> */ ],
  "tokenizer": { /* NexusTokenizer */ },
  "tensors": [ /* Vec<NexusTensorEntry> */ ],
  "hardware_profiles": [ /* Vec<HardwareProfileHint> */ ],
  "conversion_report": { /* ConversionReport */ }
}
```

### 4.1 Layer Graph Descriptors (`LayerDescriptor`)

Each entry in `layers` describes one decoder layer in execution order, allowing heterogeneous hybrid graphs (e.g., Jamba interleaving Attention and Mamba/SSM layers):

- `kind: "attention_mlp"` — Grouped-Query Attention (RMSNorm -> Q/K/V proj -> RoPE -> GQA KV-cache -> O proj -> residual) + SwiGLU MLP (RMSNorm -> Gate/Up proj -> `silu(gate) * up` -> Down proj -> residual).
  - Canonical `tensors` roles: `attn_norm`, `q_proj`, `k_proj`, `v_proj`, `o_proj`, `ffn_norm`, `gate_proj`, `up_proj`, `down_proj`.
- `kind: "attention_moe"` — Grouped-Query Attention + Sparse Top-k MoE FFN (`num_experts`, `top_k`).
  - Canonical `tensors` roles: `attn_norm`, `q_proj`, `k_proj`, `v_proj`, `o_proj`, `ffn_norm`, `router`, `expert.{e}.gate_proj`, `expert.{e}.up_proj`, `expert.{e}.down_proj`.
- `kind: "mamba_ssm"` — Mamba Selective State-Space Model (`ssm_d_inner`, `ssm_d_conv`, `ssm_d_state`, `ssm_dt_rank`) maintaining $O(1)$ per-layer recurrent state (`conv_state`, `ssm_state`).
  - Canonical `tensors` roles: `ssm_norm`, `in_proj`, `conv1d_weight`, `conv1d_bias`, `x_proj`, `dt_proj_weight`, `dt_proj_bias`, `a_log`, `d_skip`, `out_proj`.

Top-level canonical tensor names: `token_embd.weight`, `output_norm.weight`, `output.weight` (optional when `tie_word_embeddings == true`).

### 4.2 Tensor Index Entries (`NexusTensorEntry`)

```json
{
  "name": "layers.0.attn.q_proj.weight",
  "shape": [64, 64],
  "dtype": "Ternary2BitGrouped",
  "byte_offset": 16384,
  "byte_len": 1536,
  "group_size": 32,
  "scales_byte_len": 512
}
```

- `shape` is always **row-major** (`[rows, cols]` for 2D matrices). GGUF innermost-first `[ne0, ne1]` dimensions are reversed at compile time so runtimes operate on a single uniform layout.
- `byte_offset` is relative to `header.payload_offset` and is always a multiple of `header.alignment` (`64`).

---

## 5. Tensor Binary Encodings (`NexusTensorDtype`)

| Dtype | Block / Element Geometry | Binary Layout |
| --- | --- | --- |
| `F32` | 1 elem = 4 bytes | Contiguous little-endian IEEE 754 `f32`. |
| `F16` | 1 elem = 2 bytes | Contiguous little-endian IEEE 754 binary16 `u16`. |
| `Q8_0` | 32 elems = 34 bytes | GGML `Q8_0` blocks: `[f16 scale (2B), 32 × i8 quants (32B)]`. Value: `q_i * d`. |
| `Q4_0` | 32 elems = 18 bytes | GGML `Q4_0` blocks: `[f16 scale (2B), 16 nibble bytes]`. Low nibbles = elems `0..16`, high nibbles = elems `16..32`; value: `(nibble - 8) * d`. |
| `Ternary2BitGrouped` | Row-aligned 2-bit packed + `f32` group scales | See §5.1 below. |

### 5.1 `Ternary2BitGrouped` Binary Layout

For a 2D matrix of row-major shape `[rows, cols]` with column group size `G = group_size > 0`:

- `groups_per_row = ceil(cols / G)`
- `row_packed_bytes = ceil(cols / 4)`
- `scales_byte_len = rows * groups_per_row * 4`
- `packed_byte_len = rows * row_packed_bytes`
- `total_byte_len = scales_byte_len + packed_byte_len`

Payload bytes `[0 .. scales_byte_len]` store `rows * groups_per_row` little-endian `f32` Absmean scales `alpha[r, g] = mean(|W[r, g*G .. min((g+1)*G, cols)]|)`. Because every tensor starts on a 64-byte boundary, the scale slice is naturally 4-byte aligned for zero-copy `bytemuck::try_cast_slice::<u8, f32>` on little-endian hosts.

Payload bytes `[scales_byte_len .. total_byte_len]` store `rows` contiguous row-aligned 2-bit packed weight rows (`row_packed_bytes` bytes per row, 4 weights per byte, LSB-first):

| 2-Bit Code | Ternary Weight | Arithmetic Effect in Matvec |
| --- | --- | --- |
| `0b00` | `0` | Skipped (zero-skipping) |
| `0b01` | `+1` | `+ x[c]` |
| `0b10` | `-1` | `- x[c]` |
| `0b11` | Reserved (`0`) | **Must** safely evaluate to `0` (`CWE-20` invariant across scalar, AVX2, NEON, and WGPU) |

---

## 6. Hardware-Adaptive Profiles & Conversion Metrics

- `hardware_profiles` embeds three sizing hints (`edge_streamed`, `desktop_balanced`, `workstation_pinned`) derived directly from compiled payload size and MoE active-expert ratio, informing the runtime whether to stream layers via `memmap2` or pin weights in RAM.
- `conversion_report` records exact source vs. target byte counts, `compression_ratio`, `ternary_tensor_count`, `preserved_tensor_count`, and genuine per-tensor `cosine_similarity` and `mse` computed between the dequantized source tensor and the reconstructed `.nexus` tensor.

---

## 7. Security Invariants

| Standard / CWE | Enforcement in `.nexus` v1 & `nexus-ollama` |
| --- | --- |
| **FIPS 180-4 / NIST SP 800-53 SC-13** | Header bytes `[32..64]` store the SHA-256 digest of the JSON manifest, verified on every `NexusFile::open`. Ollama blob ingestion supports `--verify-digest` streaming SHA-256 checks. |
| **CWE-22 / OWASP ASVS L2 V12.3** | Ollama blob digests must strictly match `^sha256:[0-9a-f]{64}$`; model references and sharded `.safetensors` `weight_map` filenames reject `..`, `/`, `\`, and null bytes. |
| **CWE-125 / CWE-787** | Every GGUF, safetensors, and `.nexus` header/tensor slice is bounds-checked against mapped file length before creating slices or invoking SIMD kernels. |
| **CWE-190** | All element counts, block counts, alignment paddings, and offsets use checked arithmetic. |
| **CWE-400** | Hard caps enforced on manifest JSON (`64 MiB`), safetensors headers (`100 MiB`), GGUF KV/tensor counts (`1,000,000`), and GGUF array lengths (`16,777,216`). |
| **CWE-20 / CWE-369** | Reserved ternary code `0b11` always maps to `0`; zero-norm / zero-scale groups avoid division by zero. |

---

## 8. Engineering Reality Check: Verified Capabilities vs. Research-Frontier Limits

NEXUS Engine adheres to strict scientific and engineering honesty. This section distinguishes what `.nexus` v1 and its Track 2 compiler/kernels **genuinely implement and verify today** from open machine-learning research problems that **cannot** be solved by file-format conversion alone.

### Implemented & Verified Today
- **Unified Multi-Source Ingestion**: Local Ollama OCI store discovery + SHA-256 verification, zero-copy GGUF v2/v3 parsing across all 31 GGML tensor types with 21 real block dequantizers, and single/sharded HuggingFace `.safetensors` + `config.json` + `tokenizer.json` loading.
- **Native Multi-Architecture Representation & Kernels**: Genuine inference kernels and `.nexus` v1 layer-graph compilation for Dense Transformers (GQA + RoPE + SwiGLU), Sparse MoE (softmax Top-k routing + selective expert execution), Mamba/SSM (causal depthwise conv1d + ZOH selective scan with $O(1)$ recurrent state), and Hybrid Attention+SSM models.
- **Zero-Copy 64B-Aligned Binary Container & SIMD**: `memmap2`-backed `.nexus` v1 reader with FIPS 180-4 manifest verification and branchless AVX2/NEON grouped 1.58-bit ternary, `Q8_0`, and `F16` matvec kernels verified against scalar references.
- **Honest Fidelity Telemetry**: Every compilation measures and reports real per-layer cosine similarity and MSE without fabricated metrics.

### Research-Frontier Challenges (Explicitly Scoped)
1. **Post-Training Quantization (PTQ) of Dense Models to 1.58-Bit Ternary**: Converting a pretrained FP16/BF16 dense LLM directly into 1.58-bit ternary via Absmean PTQ (without BitNet b1.58 Quantization-Aware Training or post-quantization fine-tuning) introduces substantial quantization noise (typically ~0.78–0.85 cosine similarity per weight matrix and significant perplexity increase on real LLMs). `QuantPolicy::TernaryHybrid` protects sensitive layers (embeddings, norms, `lm_head`, routers, SSM state parameters) to prevent numerical collapse, while production quality on non-BitNet pretrained checkpoints requires `q8_0`, `q4_0`, or `f16` policies unless QAT weights are supplied.
2. **Cross-Architecture Distillation (Transformer Attention -> Mamba/SSM)**: `.nexus` v1 executes Attention, MoE, Mamba/SSM, and Hybrid architectures natively according to each model's true weight graph. Converting an existing Attention-only Transformer into a linear-time Mamba/SSM architecture is **not** a weight-repacking step—it requires gradient-based cross-architecture distillation (e.g., MOHAWK / MambaInLlama) over large training corpora.
3. **2%–15% Active Parameter Sparsity on Dense FFNs**: Sparse MoE architectures (e.g., Mixtral, DeepSeek-V3) natively activate only their routed top-k experts per token. Achieving comparable 2%–15% active compute on *dense* SwiGLU models without accuracy degradation requires trained activation sparsity (e.g., ReLU-fication / ProSparse / online predictor heads trained on activation traces), not static compile-time weight pruning.
4. **Single-Host NVMe Streaming of 600B-Parameter Checkpoints**: Even packed at 1.58-bit (~120 GB), streaming a 600B dense model from PCIe Gen4/Gen5 NVMe (~5–12 GB/s sequential bandwidth) is bounded by I/O physics (~0.04–0.10 tok/s if all weights are touched per token). Practical interactive throughput on massive models requires combining `.nexus` v1 zero-copy alignment and quantization with native Sparse MoE architectures (where only a small fraction of experts are fetched per token) and RAM pinning of hot layers.
