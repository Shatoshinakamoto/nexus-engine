# Native loading of other model formats: plan and coverage matrix

Started 2026-11-30 at the owner's request: NEXUS should run models stored in other formats (GGUF, safetensors,
Ollama and LM Studio models, and later ONNX, MLX, diffusers folders and the rest) **directly in `nexus-runtime`**,
with no conversion to `.nxm` first and no Ollama or llama.cpp process, and the desktop app should offer this as a
choice next to the middleware proxy mode picker.

Rule IDs: `NFL-<stage>` (Native Format Loading). Status words follow the
[native runtime plan](NATIVE-RUNTIME-PLAN.md): **native** (runs in-process on real weights, archived run),
**partial** (native with a known gap), **transcoded** (runs natively after an in-RAM re-encode at load; no file is
written), **refused** (named refusal), **none**. A row only becomes **native** with a real-model run archived in
`HistoryTest/runs/`, under the same rule as the native runtime plan: running a file in Ollama or llama.cpp is not
evidence.

This plan owns **formats** (how bytes on disk reach the engine). The [native runtime plan](NATIVE-RUNTIME-PLAN.md)
owns **architectures** (which model graphs the engine can run). A format row and an architecture row are both needed
for a model to run; the split was agreed with the "Build full native NEXUS runtime" thread on 2026-11-30.

## 1. How direct loading works (`NFL-1`, built)

```mermaid
flowchart LR
  A[GGUF file / Ollama blob / LM Studio file] --> P[bounds-checked reader<br/>gguf.rs / safetensors.rs]
  B[safetensors file, index or HF folder] --> P
  P --> C[classify_gguf / classify_safetensors<br/>same refusals as the converter]
  P --> L[shared conversion loop<br/>compiler::emit_gguf / emit_safetensors]
  L -->|F32 F16 Q8_0 Q4_0| Z[zero-copy view into the mapped source]
  L -->|K-quants IQ4 BF16 MXFP4 split/fused| T[transcode once into RAM<br/>Q8_0 by default]
  Z --> N[NexusFile::from_direct_parts<br/>virtual payload = mapped files + RAM buffers]
  T --> N
  N --> E[NexusEngine: same forward pass as .nexus]
```

- `crates/nexus-ollama/src/direct.rs`: `open_direct`, `open_gguf_direct`, `open_ollama_direct`,
  `open_safetensors_direct`, `sniff_direct_source`. The compiler's per-tensor loop was moved behind a `TensorSink`
  trait so the converter and the direct loader run the **same** code: a direct model has exactly the tensor set,
  names, shapes and layer graph a converted file would have. With zero-copy off, the bytes are identical too (tested).
- `crates/nexus-ollama/src/nexus_format.rs`: `NexusFile` can be backed by regions (mapped source files plus RAM
  buffers) instead of one `.nexus` map. `tensor_bytes` keeps its signature, so the engine, the LoRA trainer and the
  sweep code need no change.
- `crates/nexus-runtime/src/direct_load.rs`: the machine-wide setting (on/off, transcode policy, RAM cap, which stores
  to list), listing of loadable models, and name resolution for the server.
- Entry points: `nexus-runtime run model.gguf`, `run ollama:qwen2.5:0.5b`, `run lmstudio:pub/repo/file.gguf`,
  `run ./hf-folder`; `NexusEngine::load` / `load_universal` take the same; the server lists direct models in
  `/api/tags` and `/v1/models` and loads them by name; `GET/POST /v1/nexus/direct-load` and
  `GET /v1/nexus/direct-load/models` manage it. Page: [direct model loading](../features/direct-model-loading.md).

## 2. Formats matrix

### 2.1 Containers and stores

| Format / store | Status | Where it would load | What is missing |
|---|---|---|---|
| GGUF v2/v3 file (`.gguf`, any name; Ollama blobs have none) | **native** (`NFL-1`) | `direct.rs` `open_gguf_direct` | Split GGUF sets (`-00001-of-0000N.gguf`) open whole, each shard mapped in place (2026-11-30, done early from `NFL-5` for the 671B run). |
| Ollama store (`~/.ollama/models`, `OLLAMA_MODELS`) | **native** (`NFL-1`) | `open_ollama_direct`: blob + template + system + stops + projector | Cloud-only entries are listed as unavailable, not loadable (no local weights). |
| LM Studio folder (`~/.lmstudio/models`, `LMSTUDIO_MODELS`) | **native** (`NFL-1`) | `direct_load.rs` listing, `open_direct` | Picks a sibling `mmproj*.gguf` when exactly one exists. |
| Hugging Face safetensors (file, sharded `index.json`, folder with `config.json`) | **native for the families `classify_safetensors` supports** (`NFL-1`) | `open_safetensors_direct` | Gemma safetensors refused (norm semantics, native runtime plan). GPTQ, AWQ, MLX and FP8 checkpoints decode at load (`NFL-4`, done); bitsandbytes and EXL2 refused by name. |
| Hugging Face hub cache (`~/.cache/huggingface/hub/models--*/snapshots/*`) | **native, opt-in** (`NFL-5`, 2026-12-12, `NEXUS_DIRECT_HF_CACHE=1`) | listing in `direct_load.rs` | `NFL-5`: list snapshots as folders; resolve the symlinked blobs inside the cache root only. |
| `.nexus` v1 / `.nxm` v2 / `.nxm` v2.1 composite | **native** (unchanged) | `UniversalContainer` | Composite with linked GGUF members could reuse the direct loader per member (`NFL-6`). |
| llamafile (GGUF inside an APE zip) | **native** (`PRC-12b`, 2026-12-12; listing opt-in `NEXUS_DIRECT_LLAMAFILE=1`) | `llamafile.rs`, `direct.rs` | Stored GGUF member found from the ZIP records and mapped in place; real llamafile equals its GGUF ([run](../../HistoryTest/runs/2026-12-12_133904Z_runtime-llamafile-real_9bd34dd/RUN.md)). |
| PyTorch `.bin` / `.pt` / `.pth` (pickle) | **refused** by design | `sandboxed_converter.rs` | Never unpickled in-process (owner decision D5, CWE-502). Stays convert-in-sandbox. |
| ONNX (`.onnx` + external data) | **native for known exports** (`NFL-7`, 2026-12-26) | `onnx_weights.rs` | Reads the weights of transformer exports and runs them on the native graph; not a general ONNX runtime. |
| MLX (safetensors with MLX 2/4/8-bit `scales`/`biases`) | **native, decoded at load** (`NFL-4`) | `prequant.rs` | Group-wise affine dequant into the compile policy (Q8_0 default). |
| ExLlamaV2 EXL2 / EXL3 | **none** | `NFL-8` (research) | Variable-bit packing; transcode only; low priority. |
| GPTQ / AWQ safetensors (`qweight`, `qzeros`, `scales`, `g_idx`) | **native, decoded at load** (`NFL-4`) | `prequant.rs` | GPTQ 2/4/8-bit v1 and v2 zeros with act-order `g_idx`; AWQ 4-bit GEMM. AWQ GEMV / Marlin / ExLlama-v2-repacked layouts refused. |
| FP8 safetensors (`F8_E4M3` / `F8_E5M2` + `weight_scale_inv` or `weight_scale`) | **native, decoded at load** (`NFL-4`) | `prequant.rs` | Block (`weight_block_size`, default 128x128), per-tensor or per-row scales. FP8 is always decoded into memory, so a 671B FP8 set does not fit; use its GGUF. |
| Diffusers folder (`model_index.json`, per-component safetensors) | **native** for SD 1.5, SD 2.1, SDXL and SD-Turbo folders; FLUX open (no engine) | `image_diffusion_candle.rs` | `NFL-7`: load any SD 1.5 / SDXL / FLUX diffusers folder directly through the same region-backed reader; schedulers are the native runtime plan `NRT-7`. |
| whisper.cpp GGML `.bin`, Piper ONNX voices | **native** (Whisper, 2026-12-26) / external (Piper) | `speech_whisper_ggml.rs` | whisper.cpp `ggml-*.bin` files run on the native Whisper; Piper stays an external GPL worker (licence). |
| TFLite / LiteRT (`.tflite`, Gemma `.task`), Core ML, OpenVINO IR, TensorRT engines | **none, not planned** | none | Device-specific compiled graphs; convert from the original weights instead. Recorded so nobody re-opens it without a reason. |

### 2.2 GGUF tensor types (what happens to each at load)

| GGML type | Status | Cost |
|---|---|---|
| F32, F16, Q8_0, Q4_0 | **native, zero-copy** | None: the engine reads the mapped file. |
| Q4_K, Q5_K, Q6_K, Q2_K, Q3_K, Q8_K | **transcoded** to Q8_0 (or `q4_0` / `f16` by setting) | RAM about 1.06 bytes per weight at Q8_0; one dequant pass at load. Q4_K / Q5_K / Q6_K stay in place with `NEXUS_KQUANT_NATIVE=1` (`NFL-2`, opt-in since 2026-12-07), Q2_K / Q3_K with `NEXUS_LOWBIT_NATIVE=1` (`BML-1`). **Default since 2026-12-22:** all types with a kernel stay in place in a file whose main type is Q2_K (CPU with AVX2) and in any file whose copy does not fit in memory (`BML-12`) ([native low-bit kernels](../features/native-lowbit-kernels.md)). |
| Q4_1, Q5_0, Q5_1, Q8_1, IQ4_NL, IQ4_XS, TQ1_0, TQ2_0, MXFP4, BF16 | **transcoded** | Same. BF16 stays in place with `NEXUS_KQUANT_NATIVE=1` (`NFL-2`), IQ4_XS with `NEXUS_LOWBIT_NATIVE=1` (`BML-1`). |
| IQ1_S, IQ1_M, IQ2_XXS, IQ2_XS, IQ2_S, IQ3_XXS, IQ3_S | **transcoded** since 2026-12-22 (`BML-1`; refused before) | Same, through the codebook decoder checked against ggml ([IQ decoder](../features/iq-quant-dequant.md)). In place with `NEXUS_LOWBIT_NATIVE=1`. |
| I8, I16, I32, F64 | **transcoded** when they appear in a weight | Rare in LLM GGUFs. |

### 2.3 Safetensors dtypes

| dtype | Status |
|---|---|
| F32, F16 | **native, zero-copy** |
| BF16 | **transcoded** (Q8_0 default; `f16` setting keeps 16-bit); `NFL-2` adds a BF16 kernel so it stays zero-copy |
| I8, U8, I16, I32, F64 | **transcoded** |
| F8_E4M3, F8_E5M2 | **decoded at load** with their scale tensor (`NFL-4`); a bare FP8 weight without a scale is refused |

## 3. Architectures matrix (direct loading)

Direct loading supports exactly what the converter supports, because it runs the same classifier and loop. When the
native runtime thread adds an architecture to `classify_gguf` / the engine, direct loading gets it in the same PR with
no extra work. Columns: GGUF direct, safetensors direct.

| Family | GGUF direct | Safetensors direct | Owner of the gap |
|---|---|---|---|
| Llama 1-3, Mistral, Qwen 2 / 2.5 / 3, Phi-3/4, Granite 3, GLM-4, SmolLM | **native** | **native** (Llama-style `config.json`) | none |
| Gemma 1 / 2 / 3 / Gemma 4 dense 12B, 31B | **native** | **refused** (norm `1 + w`, embed scale, GeGLU not applied on the safetensors path) | native runtime plan (safetensors Gemma semantics) |
| Mixtral, Qwen3-MoE, gpt-oss, grown MoE | **native**; experts borrowed one by one when stored in an engine type | **native** for Mixtral-style experts | none |
| DeepSeek-V2 / V3 (MLA + DeepSeek MoE) | **native** for files with `attn_kv_b`; files split into `attn_k_b` / `attn_v_b` are refused the same way as in the converter | **refused** (FP8 for V3; MLA names) | `NFL-4` (FP8) + native runtime plan |
| Mamba, Mamba-2, Granite 4 hybrid, Jamba-style hybrid | **native** | **native** (synthetic tests) | none |
| Gemma 3 vision (with `mmproj`) | **native**: Ollama projector layer or a sibling `mmproj*.gguf` | n/a | other VLM families: native runtime plan `NRT-5` |
| EmbeddingGemma, Qwen3-Embedding | **native** (embedding route) | not tested | none |
| LFM2, Qwen3.5 / Qwen3-Next, Gemma 4 E2B/E4B / 26B MoE, BERT / nomic-bert / ModernBERT | **refused** (named reason) | **refused** | native runtime plan `NRT-2b`, `NRT-3` |
| Diffusion UNet / DiT, VAEs, text encoders | n/a (not GGUF in practice; `sd.cpp` GGUFs exist) | **native** for U-Net models (SD 1.5 / 2.1 / SDXL); DiT open (`OGEC-8`) | `NFL-7` + `NRT-7` |
| Whisper, MusicGen, ViT, DistilBERT | candle from safetensors (fixed models) | **native** for the bundled models | `NFL-7`: user folders, whisper.cpp files and ONNX exports |

## 4. What each runtime mode can use

The owner asked where each format fits in the runtime. Direct loading produces the same `NexusFile` the engine already
runs, so every engine feature that reads weights through `tensor_bytes` works unchanged:

| Runtime feature | Direct GGUF / safetensors | Note |
|---|---|---|
| Chat, completions, streaming, tool calls (`/api/chat`, `/v1/chat/completions`) | yes | Ollama chat template, system prompt and stops come from the Ollama manifest; HF `tokenizer_config.json` template for safetensors. |
| Continuous batching, prefix cache, paged KV | yes | Same engine. |
| Native sweep modes (`sweep_exec.rs`), sliced loads | yes | Zero-copy tensors page in from the source file like a `.nexus` file. When the converted copy would not fit in memory, K-quant and BF16 matrices run as stored in the file instead (`NFL-3`). |
| LoRA training (`lora_train.rs`) and `.nxu` adapters | yes for supported families | Adapters record the base model digest: a direct model's identity is the source file digest (Ollama) or its name; `NFL-6` defines a stable base id for direct models. |
| Weight verification at load | not applicable | No compiled payload digest exists. Ollama blobs can be checked against their sha256 (`verify_ollama_digest`). |
| Growth (`grow_native.rs`), merge, quantise, fuse | unchanged: they still write `.nxm` files | Growth reads GGUF directly already (grow scan). |
| GPU Q8 offload | yes for Q8_0 tensors | Transcoded tensors are Q8_0 by default, so they qualify. |

## 5. Goals

| Goal | Done when |
|---|---|
| `G-NFL1` Any GGUF / Ollama / LM Studio / safetensors model the converter supports runs in NEXUS without converting | Real runs on a Q4_K_M and a Q8_0 Ollama model and a BF16 safetensors folder, native, archived (first PR). |
| `G-NFL2` Common quantised GGUFs run without extra RAM | Q4_K, Q6_K, BF16 zero-copy with native matvec kernels; tokens/s and peak RSS measured against the transcoded path. |
| `G-NFL3` Large models (70B to 671B) load directly within the machine's budget | Slice-wise transcode and RAM cap tied to the sweep budget; a 70B Q4_K_M runs directly on the owner's PC (A:). |
| `G-NFL4` Pre-quantised HF formats (FP8, GPTQ, AWQ, MLX) load directly | Each format: one real model answers a fixed question set, archived. |
| `G-NFL5` Every model a user already has on disk is listed and loadable from the desktop | Desktop shows the direct-load switch next to the mode picker and lists Ollama, LM Studio, HF cache and models-folder files with their source. |
| `G-NFL6` Non-LLM folders (diffusers, Whisper, ONNX exports) load directly | One real model per kind, archived. |

## 6. Staged tasks

Each stage is one or more small PRs, merged lowest number first after local tests; each closes with a real run
archived in `HistoryTest/runs/`.

| Stage | Tasks | Status |
|---|---|---|
| `NFL-1` Direct loader | `TensorSink` refactor of the compiler loop; region-backed `NexusFile`; `direct.rs`; runtime setting, listing, name resolution, routes, CLI; tests (exact match with compiled file when transcoding all; zero-copy bytes equal source bytes; MoE experts borrowed; Ollama template carried; safetensors; RAM cap; truncated file; server names never become paths); real runs; feature page. | **done in this PR** |
| `NFL-1b` Desktop | Direct-load switch beside the proxy mode picker (Chat footer and Runtime page): on/off, transcode policy, RAM cap; model picker shows a "direct" badge and the source (Ollama, LM Studio, file, folder); calls `GET/POST /v1/nexus/direct-load`. | **in this PR** (see section 7) |
| `NFL-2` Native K-quant and BF16 kernels | Q4_K, Q6_K (then Q5_K, Q3_K, Q2_K) and BF16 matvec in the engine's row encodings (`RowEncoding`), SIMD where the Q8 path has it; `engine_dtype_for` then borrows them. Reference: ggml `dequantize_row_q4_K` / `vec_dot_q4_K_q8_K` (MIT) and candle's k-quant kernels. Tests against the dequantise-then-f32 result. | [x] Closed 2026-12-12 (partial-row review): Q4_K, Q5_K, Q6_K and BF16 native kernels (portable + AVX2, same bits) behind `NEXUS_KQUANT_NATIVE=1`; Q3_K / Q2_K deliberately not planned until demand. remaining work: PRC-10, PRC-11 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: part done 2026-12-07: Q4_K, Q6_K and BF16 native (portable + AVX2, same bits), opt-in `NEXUS_KQUANT_NATIVE=1` ([feature page](../features/native-kquant-kernels.md)); 7B loads in 0.1 s instead of 74 s at half the RAM, decode 0.92x in the cloud. Open: default-on decision after the PC pass, multi-input kernel for prompts, Q5_K / Q3_K / Q2_K; Q5_K native 2026-12-08 (same switch; Qwen 2.5 0.5B Q5_K_M tokens equal, [run](../../HistoryTest/runs/2026-12-08_191045Z_runtime-kquant-native_3af4e13/RUN.md)); Q3_K / Q2_K not planned until demand |
| `NFL-2b` IQ types | Port ggml IQ grids (IQ1_S/M, IQ2_XXS/XS/S, IQ3_XXS/S) for dequant; transcode at load. | done (`crates/nexus-ollama/src/iq_dequant.rs`) |
| `NFL-3` Big models directly | Transcode lazily per slice (only the slice being swept is held in RAM), default RAM cap from `memory_arbiter` / sweep budget, split GGUF join (done 2026-11-30); 70B Q4_K_M on the PC (A:), then the 671B DeepSeek GGUF set directly (coordinate with the native runtime thread, which owns the 671B run). | [~] Partial 2026-12-26 (built; the 70B and 671B runs on the PC are open; when the converted copy of a K-quant GGUF or BF16 safetensors model would not fit in memory, its matrices run as stored in the file: `native_weights.rs`, `tests/bml12_copy_over_memory.rs`. The 70B and 671B timings are on the PC list) |
| `NFL-4` Pre-quantised HF formats | FP8 block-scaled, GPTQ / AWQ int4 (incl. `g_idx`), MLX affine 4/8-bit: decoded to FP32 per tensor at load (`crates/nexus-ollama/src/prequant.rs`), then encoded by the compile policy. bitsandbytes NF4 refused by name (not built: no measured demand). | done 2026-12-08 ([`2026-12-08_193039Z_runtime-prequant_1836da1`](../../HistoryTest/runs/2026-12-08_193039Z_runtime-prequant_1836da1/RUN.md), [`2026-12-08_193112Z_runtime-prequant_1836da1`](../../HistoryTest/runs/2026-12-08_193112Z_runtime-prequant_1836da1/RUN.md)) |
| `NFL-5` More places models live | HF hub cache listing (symlinks resolved inside the cache root only), llamafile, split GGUF (**done** 2026-11-30: `GgufFile::open_split`, direct loader and converter), `NEXUS_DIRECT_DIRS` extra folders. | [x] Closed 2026-12-12 (partial-row review): HF hub cache listing and `NEXUS_DIRECT_DIRS` built 2026-12-12 ([run](../../HistoryTest/runs/2026-12-12_122932Z_runtime-nfl5_94dcd67/RUN.md)); llamafile built 2026-12-12 ([real run](../../HistoryTest/runs/2026-12-12_133904Z_runtime-llamafile-real_9bd34dd/RUN.md)); split GGUF done (`GgufFile::open_split`, direct loader, converter). remaining work: PRC-12 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: partly done |
| `NFL-6` Identity and integrity of direct models | Stable base id for `.nxu` adapters and generation records (source digest or a streamed sha256 computed once and cached by size+mtime); optional "verify on load" for any file; provenance in `/api/show`. | done 2026-12-07: `direct_identity.rs`, setting `identity` (`off` default, `digest`, `verify` against `<file>.sha256`), `NEXUS_DIRECT_IDENTITY`, desktop select; `/api/show` reports `nexus.source` and `nexus.source_digest` ([unit](../../HistoryTest/runs/2026-12-07_224122Z_runtime-direct-identity_3ba26a2/RUN.md), [real](../../HistoryTest/runs/2026-12-07_224123Z_runtime-direct-identity_3ba26a2/RUN.md)). Desktop select unrun (no node_modules in the cloud): PC pass |
| `NFL-7` Non-LLM folders | Diffusers folders for SD 1.5 / SDXL / FLUX through the region reader into the candle pipelines; Whisper GGUF/GGML; ONNX exports of known models (read weights, native graph). | [~] Partial 2026-12-26 (FLUX folders are open; ONNX exports: `onnx_weights.rs`; whisper.cpp files: `speech_whisper_ggml.rs`; both compared with the original weights on real models, [run](../../HistoryTest/runs/2026-12-26_175528Z_runtime_920c0dd/RUN.md); SD 1.5, 2.1 and SDXL folders were already native. FLUX needs the diffusion transformer engine of `OGEC-8`) |
| `NFL-8` Research | EXL2/EXL3 transcode, AQLM/QuIP#; decide yes/no per measured demand. | todo |

## 7. Desktop requirement (owner, 2026-11-30)

"Update the nexus desktop to display next to the middleware proxy selection option." The Chat footer has a quick mode
picker (Standard, Native, Mamba, Fourth: the proxy's `active_model_mode`). Beside it the desktop shows a
**Model files** control:

- **Converted** (direct loading off): only `.nexus` / `.nxm` files are listed and loaded.
- **Direct** (default): the runtime also lists and runs GGUF files, installed Ollama and LM Studio models and
  safetensors folders, with no conversion. A tooltip says tensors in K-quant or BF16 types are re-encoded into RAM
  at load (Q8_0) unless the runtime runs with `NEXUS_KQUANT_NATIVE=1` (`NFL-2`, opt-in). Since 2026-12-22 the text on
  the Model files page also names the exception: a Q2_K file on a processor with AVX2 is read straight from the file.

The same switch, with the transcode policy and RAM cap, is on the Runtime page. Models loaded directly carry a
"direct" badge and their source in the model picker. The setting is saved by the runtime
(`<models dir>/direct-load.json`) through the management route, so the proxy, the CLI and the desktop agree.

## 8. Security

- Every byte of a foreign file is untrusted: parsing uses the existing bounds-checked GGUF and safetensors readers;
  every borrowed range is checked when it is recorded, when the `NexusFile` is built and on every read (CWE-125,
  CWE-190).
- HTTP model names are matched against the listing; they are never joined into a path. Folder entries are
  canonicalised and must stay inside the models folder (CWE-22, CWE-59).
- Transcoding has an optional RAM cap checked before each allocation (CWE-400); since `NFL-3` a copy that would not fit in memory is avoided by default.
- Pickle formats are never loaded in-process (CWE-502). Unknown architectures and tensors are refused with a reason
  (CWE-754).
- Changing the setting is a management route (token + local origin, CWE-306) and is logged as a security event
  (NIST AU-2). Listings carry names and sizes only (CWE-200).
- The source file is mapped read-only; as with any mapped model, changing it while it is loaded is unsupported. A
  size change between parse and map is refused (CWE-367).

## 9. Progress log and later PC pass

- 2026-12-08: `NFL-4` done: GPTQ (2/4/8-bit, v1/v2 zeros, act-order), AWQ GEMM 4-bit, MLX affine 2/4/8-bit and FP8 (block / per-tensor / per-row) safetensors decode at load into logical FP32 weights, then the usual policy (Q8_0). Unit tests pack with the reference layouts and require exact decode ([`2026-12-08_193018Z_ollama-prequant_1836da1`](../../HistoryTest/runs/2026-12-08_193018Z_ollama-prequant_1836da1/RUN.md)); real layers vs the BF16 originals: MLX 9-10 %, GPTQ 13-18 %, AWQ 10-13 % (o_proj raw; others after the AWQ column fold), FP8 2.7 % ([`2026-12-08_193039Z_runtime-prequant_1836da1`](../../HistoryTest/runs/2026-12-08_193039Z_runtime-prequant_1836da1/RUN.md)); chat on Qwen2.5 0.5B: GPTQ 3/3, AWQ 3/3, MLX 2/3 (the 4-bit model's own answer) ([`2026-12-08_193112Z_runtime-prequant_1836da1`](../../HistoryTest/runs/2026-12-08_193112Z_runtime-prequant_1836da1/RUN.md)). Fetch ids `qwen2.5-0.5b-instruct-{gptq-int4,awq,mlx-4bit}`, `qwen3-0.6b-fp8`, `qwen3-0.6b` (reference) pinned.
- 2026-12-08: `NFL-2` Q5_K native kernel (portable + AVX2, same bits; decoder equal to ggml's loop and to the load-time dequantiser), behind the same `NEXUS_KQUANT_NATIVE=1`; real Qwen 2.5 0.5B `Q5_K_M` ([`2026-12-08_191041Z_kernels-kquant_3af4e13`](../../HistoryTest/runs/2026-12-08_191041Z_kernels-kquant_3af4e13/RUN.md), [`2026-12-08_191045Z_runtime-kquant-native_3af4e13`](../../HistoryTest/runs/2026-12-08_191045Z_runtime-kquant-native_3af4e13/RUN.md)). Fetch id `qwen2.5-0.5b-instruct-q5km-gguf` added to the pinned lock.
- 2026-12-07: `NFL-6` done: direct models get a sha256 identity (`identity: digest`, cached by size + mtime) or are verified on every load against `<file>.sha256` (`identity: verify`, fail closed); `/api/show` shows `nexus.source` and `nexus.source_digest` ([`2026-12-07_224122Z_runtime-direct-identity_3ba26a2`](../../HistoryTest/runs/2026-12-07_224122Z_runtime-direct-identity_3ba26a2/RUN.md), [`2026-12-07_224123Z_runtime-direct-identity_3ba26a2`](../../HistoryTest/runs/2026-12-07_224123Z_runtime-direct-identity_3ba26a2/RUN.md)).
- 2026-12-07: `NFL-2` Q4_K / Q6_K / BF16 native kernels, opt-in ([`2026-12-07_212451Z_kernels-kquant_3ea4556`](../../HistoryTest/runs/2026-12-07_212451Z_kernels-kquant_3ea4556/RUN.md), [`2026-12-07_212451Z_runtime-kquant-native_3ea4556`](../../HistoryTest/runs/2026-12-07_212451Z_runtime-kquant-native_3ea4556/RUN.md), [`2026-12-07_212515Z_runtime-kquant-native_3ea4556`](../../HistoryTest/runs/2026-12-07_212515Z_runtime-kquant-native_3ea4556/RUN.md)).

Checks for the later full PC pass (CPU only, A: drive):

1. `NEXUS_KQUANT_NATIVE=1` vs default on a 7B-14B `Q4_K_M` and a `Q5_K_M` GGUF (`tests/kquant_native.rs` with `NEXUS_KQUANT_MODEL`,
   `NEXUS_KQUANT_SKIP_F16=1`, `NEXUS_KQUANT_GEN=32`): decode tok/s warm, load time and peak RAM. If decode is at least
   as fast on the memory-bound PC, turn it on by default.
2. `NFL-6` on the PC: `identity: digest` on a large GGUF (first-load hash time on NVMe, cached reload), `verify` with a
   `sha256sum` pin file, and the desktop Runtime › Direct loading "Model fingerprint" select (save, reload, value kept).
3. `NFL-4` on the PC: full chat on `qwen3-0.6b-fp8` (1 GB, did not fit the cloud disk; cloud checked its layers only)
   with `tests/real/runtime/test_prequant_real.py`, and load time + peak RAM of one 7B GPTQ or AWQ checkpoint through
   the desktop direct loader (decode cost is one FP32 tensor at a time).
