# Native Ollama / GGUF / SafeTensors Ingestion and Compiler (F-21)

## Overview

`crates/nexus-ollama` is the native Track 2 ingestion and compilation layer. Its code covers Ollama manifests/content-addressed blobs, GGUF v2/v3 tensors and supported quant encodings, SafeTensors (including sharded inputs), architecture metadata, synthetic fixtures, and writing the versioned `.nexus` container described in [`../specs/nexus-format.md`](../specs/nexus-format.md).

The compiler is intended to inspect and validate source data before conversion, preserve model identity/metadata, report conversion fidelity, and reject malformed or unsafe paths. The implementation and integration tests are present in the repository; do not infer broad checkpoint compatibility, production security, or quality preservation without running the Rust tests and comparing real model outputs. In particular, dense-to-MoE or dense-to-SSM transformations are not general file rewrites: they require model-specific training or distillation.

**Verification caveat:** the toolchain was unavailable during the branch's local validation. Run `cargo test -p nexus-ollama` and the full workspace suite before release claims. F-21 is M6 work in progress, not a claim that every Ollama tag or Hugging Face repository is supported.


## How it works

The native compiler resolves the local model, reads container metadata and
tensors, maps supported architecture roles and writes either a `.nexus` v1
container or a 4096-byte page-aligned 8-segment `.nxm` v2 container
(`--format auto|nexus-v1|nxm-v2`, `compile_auto_format`, `wrap_nexus_v1_into_nxm_v2_streaming`)
with a conversion report and domain-separated SHA-256 segment Merkle root
(`NXM_COMPILED_MERKLE_SCHEME`). Native container inspection and loading route
through a single magic-byte entry point (`UniversalContainer::open` in
`crates/nexus-ollama/src/universal.rs`, `UNX-FMT-02`), identifying `.nexus` v1,
`.nxm` v2, and page-aligned `SafeTensors-NX` from header bytes rather than file
extensions and mapping embedded `SEG 2` payloads from the same open file handle
(`NexusFile::open_range_from_handle`). GGUF pre-tokenizer and SentencePiece
space-prefix metadata, and the supported `qwen3-coder` Ollama config renderer,
are preserved in optional tokenizer fields. The renderer is not inferred from
the model name; other renderers are not implemented by this path. Existing files
need reconversion to acquire the new fields. Tensor fidelity metrics are not an
inference parity test.

**Word lists in `tokenizer.json`** (safetensors folders, since 2026-12-26). Two kinds of list call themselves `BPE`. The
GPT-2 kind (Qwen, Llama 3) writes a space as `Ġ`. The SentencePiece kind (Gemma, Llama 2, TinyLlama, Phi-3, Mistral)
writes it as `▁`. The file's own normalizer and pre-tokenizer say which kind it is, and that is what decides
(`sentencepiece_prefix` in `crates/nexus-ollama/src/safetensors.rs`), not the letters that occur in the list: SentencePiece
lists contain `Ġ` too, as a letter of Maltese. Before, such a list was read as a GPT-2 list, so prompts were split into the
wrong pieces and answers showed `▁` in place of spaces. **Models that were converted from such a folder before this date
must be converted again.** Checked piece by piece against Hugging Face's own library with four public lists
(`crates/nexus-runtime/tests/hf_sentencepiece_tokenizer.rs`). One difference is kept on purpose: newer Mistral files add no
space mark in front of a text that itself begins with a space. NEXUS always adds it, as the original SentencePiece
program and the GGUF files of the same model do.

### Model families and their semantics (mock audit MA-22, MA-23)

Families that need more than the plain Llama graph carry an `architecture.variant` block in the manifest, written
at conversion time from the GGUF metadata (the values follow llama.cpp, which defines GGUF). Older files have no
block and read back unchanged.

| Family (GGUF `general.architecture`) | What the converter and engine do |
|---|---|
| `phi3` (Phi-3, Phi-3.5, Phi-4, Phi-4-mini) | `attn_qkv` is split by rows into Q, K and V; the fused `ffn_up` (`2 x feed_forward_length` rows) into gate (first half) and up; partial rotary (`rope.dimension_count`, 96 of 128 on Phi-4-mini); LongRoPE: `rope_factors_short`/`rope_factors_long` and `rope.scaling.attn_factor`; `attention.sliding_window` when it is smaller than the context; `<\|role\|>...<\|end\|>` chat turns (with newlines for Phi-3 templates) |
| `gemma2` from a Hugging Face folder (safetensors, since 2026-12-22) | the same graph as the GGUF form in the next row: tensor names are mapped, every RMS norm is stored as `1 + w` (the file holds `w`), and window, soft-caps, attention scale and head size come from `config.json`. `gemma` and `gemma3` folders are refused with the reason: use their GGUF form |
| `gemma`, `gemma2`, `gemma3` | embedding times `sqrt(hidden_size)`; GeGLU (tanh GELU) MLP; Gemma 2/3 post-attention and post-FFN norms; Gemma 2 attention and final logit soft-caps and 2-layer local/global pattern; Gemma 3 6-layer pattern (`i % 6 < 5` slides) with RoPE base 10 000 on local layers and the declared base and linear scaling on global ones; 27B attention scale `1/sqrt(hidden/heads)`; `<start_of_turn>`/`<end_of_turn>` chat turns |
| `gpt-oss` (gpt-oss-20b, gpt-oss-120b) | MXFP4 expert weights (GGML type 39: 32 values per 17-byte block, E8M0 scale) are read; attention sinks join each head's softmax; YaRN RoPE (`rope.scaling.type = yarn`, factor and original context from the file, NeoX layout); every second layer uses a 128-token window; router and experts have biases (packed expert biases are split one per expert) and use swiglu_oai (`g = min(gate, 7)`, `u = clamp(up, -7, 7)`, `g * sigmoid(1.702 g) * (u + 1)`); Harmony chat (`<\|start\|>role<\|message\|>...<\|end\|>`, reply opened on the `final` channel, stops on `<\|return\|>`) |
| `gemma4` dense (Gemma 4 12B, 31B) | embedding times `sqrt(hidden)`; GeGLU; sandwich norms; attention scale 1.0 with Q/K norms and a weightless V norm; 5 sliding layers (head 256, 8 KV heads, RoPE base 10 000, window 1024) then 1 global layer (head 512, 1 KV head on 12B, base 1 000 000, proportional RoPE from `rope_freqs`); K reused as V where `attn_v` is absent; `layer_output_scale` times the residual stream; final logit soft-cap; `gemma4` BPE tokenizer (spaces as U+2581, split on newline runs); `<\|turn>role ... <turn\|>` chat with an empty thought channel before the reply |
| `gemma4` E2B/E4B, 26B-A4B | refused at conversion: per-layer embeddings, shared KV layers and the Gemma 4 MoE are not implemented |
| `granitehybrid` (Granite 4.0 H 350M, 1B, Micro, Tiny, Small) | Mamba-2 layers (SSD recurrence: grouped `B`/`C`, per-head decay `ssm_a`, `D` skip, `silu(z)` gate, grouped RMS norm) mixed with attention layers that use no RoPE; `head_count_kv` per layer (0 for Mamba-2 layers); the Granite 3 scales; dense FFN or 64-expert MoE plus a shared expert; `<\|start_of_role\|>` chat turns |
| `glm4` (GLM-4 9B/32B, GLM-4.6V-Flash text) | `ffn_up` of `2 x ff` rows split into gate and up; Q/K/V biases; sandwich norms; partial rotary (64 of 128); adjacent-pair RoPE, or split-half when `rope.dimension_sections` is set (GLM-4.xV M-RoPE: equal for text); `[gMASK]<sop><\|user\|>` chat with `/nothink` and an empty `<think></think>` |
| Vision-language GGUFs (`gemma3` 4B/12B/27B, `qwen3vl`, `mistral3` / Ministral 3) | the text model converts; tensors of the vision or audio tower and the projector (`v.`, `mm.`, `a.`, HF `vision_tower.`, `visual.`, `multi_modal_projector.`) are left out with a stderr note, so text prompts work and image input does not. The rule is an exact prefix list: a tensor inside a text layer is never skipped (MA-34) |
| `mistral3` (Ministral 3 3B/8B/14B) | YaRN RoPE from `rope.scaling.*` (factor, original context, `beta_fast`/`beta_slow`) with the HF attention factor from `mscale` / `mscale_all_dim` (1.0 for Ministral 3) |
| `qwen3vl` (Qwen3-VL text) | Qwen3 text graph with split-half RoPE (llama.cpp IMROPE gives the same rotation for text) |
| `llama` with MLP biases (Granite Code 3B/8B/20B/34B) | `ffn_gate`/`ffn_up`/`ffn_down` biases added after each projection, plus the Q/K/V/O biases already supported |
| `gptoss` (no hyphen: Ollama's first gpt-oss layout) | refused with the fix: `ollama pull gpt-oss:20b` now downloads the llama.cpp layout (`gpt-oss`), which converts |
| `qwen35`, `qwen35moe` (Qwen3.5, Qwen3.6) | native since 2026-12-01: Gated DeltaNet layers, gated attention, `nextn` block left out ([native-qwen35.md](native-qwen35.md)) |
| `qwen3next` (Qwen3-Next) | refused: its grouped `ssm_ba` beta/alpha layout is not split yet |
| Embedding models (`bert`, `nomic-bert`, `gemma-embedding`, …, or any file with `pooling_type` set or `attention.causal = false`, such as embeddinggemma and qwen3-embedding) | refused: they produce vectors, not text, so a chat model made from them only prints garbage |
| Gemma 1 and 3 from safetensors | refused at conversion (the `1 + w` norm convention is applied to Gemma 2 folders only); convert the GGUF build |

A split whose rows do not add up to the declared heads, an unknown activation, a rotary size larger than the head or
a zero window is refused (fail closed, CWE-754) instead of guessed.

LongRoPE uses one factor set for a whole sequence. By default the short set is used and positions stop at the
original training context; `NEXUS_ROPE_LONG=1` selects the long set for the full declared context
([environment variables](../configuration/environment-variables.md)).

### Finding installed models (MA-26, MA-27)

- `nexus-ollama list` prints the local Ollama models (stdout, JSON array). Ollama **cloud models** (manifests whose
  config names `remote_host` / `remote_model` and that carry no weights, such as `gpt-oss:120b-cloud`) and manifests
  whose weights blob is missing are not listed; each is named on stderr as `{"unavailable": {...}}` with its reason.
  Converting a cloud model answers "is an Ollama cloud model: it runs on a remote service and has no weights on this
  computer". The remote host is never echoed (CWE-200).
- `nexus-ollama list-lmstudio [--models-dir DIR]` lists LM Studio downloads: GGUF files (`gguf`), vision projectors
  (`projector`, not language models on their own) and Hugging Face safetensors folders (`safetensors_dir`). The folder
  is `--models-dir`, `LMSTUDIO_MODELS`, `~/.lmstudio/models` or `~/.cache/lm-studio/models`. Any listed `path` can be
  given to `nexus-ollama compile` or to the convert and fuse jobs as is; nothing is copied.

## How it is secure

Model paths and binary sizes are validated at the ingestion boundary to reduce
CWE-22 and CWE-400 risks, consistent with OWASP ASVS input-validation principles.
`UniversalContainer::open` enforces magic-over-extension dispatch (`UNX-SR-02`,
CWE-436), refuses pickle (`0x80`), ZIP (`PK\x03\x04`), GGUF, and unknown magics
fail-closed in the native container loader (`UNX-SR-01`, `UNX-INV-10`), caps
`.nxm` v2 `SEG 0`/`SEG 1` metadata reads at 16 MiB (`CWE-400`), verifies the
segment Merkle root before mapping `SEG 2` (`UNX-SR-06`, FIPS 180-4), and maps
weights from the same open file handle (`UNX-SR-19`, CWE-367). Treat checkpoints
as untrusted input and apply resource limits.

## How to use it

Use `nexus-ollama inspect <model>` to inspect a cached model, `.nexus` v1, or
`.nxm` v2 container, and `nexus-ollama compile <source> --output <path.nxm> --format nxm-v2`
(or `--help`) for supported conversion arguments. Without `--policy` the weights
are stored as `q8_0`. The ternary policies must be named, because they suit only
models that were trained for ternary weights. The Windows
validation guide explains the default live-model plan, its large-model resource
requirements, and how to select additional exact cached tags or run Llama only.

## Dependencies

The native compiler requires the Rust workspace toolchain; Ollama model lookup
requires a readable local model store. No live validation model is downloaded.

## Limitations

Conversion success and preserved tensor bytes do not prove correct tokenizer,
chat-template, or runtime inference behavior. Not all model families or tensor
encodings are supported.

## Troubleshooting

Check the inspection report and model-store path when lookup fails. For incorrect
output, retain the conversion report and compare actual inference with the
original model, not just tensor similarity.

## Test evidence

- 2026-11-30, vision-language, YaRN and biased MLP: real Ollama `ministral-3:3b`, `qwen3-vl:2b`, `gemma3:4b` and `granite-code:3b` files (digests checked) convert and chat; 11 of 12 answers are right and the twelfth is a fragment from the 3B code model ([`2026-11-30_061800Z_ollama-families_7ae36e1`](../../HistoryTest/runs/2026-11-30_061800Z_ollama-families_7ae36e1/RUN.md))
- 2026-11-29, Granite 4 hybrid, Gemma 4 and GLM-4: real Granite 4.0 H 350M/1B/Tiny, Gemma 4 12B and GLM-4.6V-Flash GGUF files convert and chat; 14 of 15 checks pass (the 350M model answers "France" to the capital question) [`2026-11-29_214051Z_model-families_68e8ec4`](../../HistoryTest/runs/2026-11-29_214051Z_model-families_68e8ec4/RUN.md).
- 2026-11-29, gpt-oss: the real gpt-oss-20b MXFP4 GGUF (12.1 GB) converts to `.nexus` q4_0 in 351 s and answers "Paris", an ocean sentence and "The product of 12 and 7 is 84."; [`2026-11-29_090313Z_gpt-oss_7ff5395`](../../HistoryTest/runs/2026-11-29_090313Z_gpt-oss_7ff5395/RUN.md).
- 2026-11-29, model families: real Phi-4-mini (Q4_K_M) and Gemma 3 270M (Q8_0) GGUF files convert to `.nxm` and answer correctly in the cloud; [`2026-11-29_083147Z_model-families_0d58276`](../../HistoryTest/runs/2026-11-29_083147Z_model-families_0d58276/RUN.md).

- The Ollama crate's unit tests (47 `#[test]` cases in `crates/nexus-ollama/src/`) and its 8 integration test files pin the store ingestion and readers: `~/.ollama/models` discovery (`manifests/` + `blobs/sha256-*` with the `CWE-22` allow-list and SHA-256 verification), GGUF v2/v3 reading with 21 GGML block dequantizers, `.safetensors`/`config.json`/sharded-index parsing, the architecture classifier (Dense Transformer, Sparse MoE, Mamba/SSM & Hybrid) and the unified `.nexus` v1 container (F-21/F-22, `M6`).
- Run with `cargo test -p nexus-ollama` and the full workspace suite; the toolchain was unavailable during the branch's local validation, so the release gate is the workspace run (F-21 is M6 work in progress, not a claim that every Ollama tag or Hugging Face repository is supported).
