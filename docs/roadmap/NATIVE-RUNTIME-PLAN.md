# Native NEXUS runtime: coverage audit and staged plan

Started 2026-11-30 at the owner's request: every capability the project tests must run **inside NEXUS**
(`nexus-runtime`, in-process Rust), not through Ollama or llama.cpp. Running a converted `.nxm` / `.nexus` file in
Ollama or llama.cpp proves only that the file is well formed; it is not evidence that NEXUS can run the model.
From this plan on, a capability counts as done only when a **native NEXUS run on a real model file** is archived in
`HistoryTest/`.

Loading models from other file formats (GGUF, safetensors, Ollama, LM Studio) without converting them is planned
separately in the [native format loading plan](NATIVE-FORMAT-LOADING-PLAN.md) (`NFL-*`); this plan owns the
architectures those files contain.

Rule IDs: `NRT-<stage>` (one per stage). Status words: **native** (runs in-process on real weights, archived run),
**partial** (native but a known gap), **contract only** (validation and shapes, no model math), **external**
(runs in a separate non-NEXUS process), **refused** (named refusal), **none**.

## 1. Audit: what the runtime really does today (read from the code, 2026-11-30)

| Modality / model type | Status | Where | What is real, what is missing |
|---|---|---|---|
| Text, dense transformer (Llama, Qwen 2/2.5/3, Mistral, Phi-3/4, Gemma 1/2/3, Gemma 4 12B/31B, Granite 3, GLM-4, gpt-oss) | **native** | `engine.rs`, `nexus-ollama/arch.rs` | Full forward pass on `.nexus` v1 (q4_0, q8_0, f16, ternary). Batched forward only for plain Llama-style layers; Gemma/Phi run token by token. |
| Text, sparse MoE (Mixtral, Qwen3-MoE, gpt-oss, grown MoE) | **native** | `engine.rs` `run_sparse_moe_block` | True top-k, plus DeepSeek routing (softmax or sigmoid, selection bias, groups, scale; `NRT-3`). |
| Text, DeepSeek-V2/V3 multi-head latent attention | **native** (`NRT-3`) | `engine.rs` `run_mla_attention_block`, [feature page](../features/native-deepseek.md) | Absorbed MLA, latent-only cache; DeepSeek-Coder-V2-Lite answers natively and matches an independent reference. The 671B (fused Q4_0, 9-shard GGUF, loaded directly) answers natively on the owner's PC. LoRA training native since `NRT-3b`. |
| Text, SSM / hybrid (Mamba, Mamba-2, Granite 4 hybrid) | **native** | `engine.rs` | LFM2 short-conv native since 2026-12-05 ([native-lfm2.md](../features/native-lfm2.md)). Missing: Qwen3-Next (grouped `ssm_ba`). Qwen3.5 / Qwen3.6 Gated DeltaNet native since 2026-12-01 ([native-qwen35.md](../features/native-qwen35.md)). |
| Gemma 4 E2B/E4B (per-layer embeddings, shared-KV layers), Gemma 4 26B-A4B MoE | **native** (`NRT-3`, 2026-12-06) | `engine.rs` `apply_ple`, `run_gemma4_moe_ffn`, [feature page](../features/native-gemma4.md) | E2B logits match a float64 reference to 6.5e-7 (F16 transcode); 26B-A4B layout matches it on a synthetic model (3.5e-6); the real 26B answers correctly on the owner's PC (CPU), and its tokens match llama.cpp on the same file. E2B/E4B prefill batched since 2026-12-07 (bit-identical, `Q4_0` multi-input kernel); the 26B-A4B layer and cube passes are token by token. |
| Vision-language (Gemma 3, Qwen3-VL, Ministral 3) | **native for Gemma 3** (since NRT-1), none for the others | `vision.rs` is contract only; `embed_rerank.rs` only counts image parts | No vision encoder, no image decode in chat, no way to feed embeddings into the text model. Stage 1 closes this for Gemma 3. |
| Embeddings (`/v1/embeddings`) | **native for EmbeddingGemma / Qwen3-Embedding** (since NRT-2) and **BERT / nomic-bert** (since NRT-2b) | `engine.rs` `embed_text`, `encoder_bert.rs`, `embed_rerank.rs` | Full forward pass, pooling, dense, L2; BERT-family on its own bidirectional post-LN encoder with native WordPiece. Still refused: nomic-bert-moe, Jina (ALiBi), ModernBERT; chat models still answer with the token-row mean. |
| Rerank | **partial, weak** | `embed_rerank.rs` | Cosine over the same mean-pooled token rows. No cross-encoder. |
| Training (LoRA on a frozen base) | **native for dense Llama / Mistral / Qwen 2-3 / Granite** (since NRT-9) and **DeepSeek-V2/V3** (since NRT-3b) | `lora_train.rs`, `lora_overlay.rs` | Trainer equals the engine's forward; adapters signed as `.nxu` and applied by the engine. Models larger than RAM train slice-swept (since NRT-10). Missing: other MoE families and Gemma layers, a 671B training run, multi-peer pipelines, the server loading adapters, DP. |
| Tool / function calling | **native** (text level) | `tool_calls.rs` | Prompt block, bounded parser, allowlist and JSON checks. Works with any chat model the engine runs; quality depends on the model's tool template (Qwen, Llama 3.x, gpt-oss Harmony). No per-family native tool templates yet. |
| Diffusion text-to-image, image-to-image (SD-Turbo) | **native** | `image_diffusion_candle.rs` | Real on CPU via candle. Missing: SDXL, SD 1.5 full-step schedulers, FLUX, LoRA on diffusers, `.nxm` packing of diffusers folders. |
| Image classification (ViT safety model) | **native** | `media_safety_models.rs` | candle ViT. |
| Speech-to-text (Whisper) | **native** | `speech_asr_candle.rs` | candle Whisper tiny/base/small. |
| Voice activity | **native** | `speech_vad.rs` | |
| Text-to-speech (Piper) | **external** | `speech_tts_worker.rs` | Separate GPL process by design (licence), not in-process. |
| Voice cloning (kNN-VC) | **external** | `voice_clone_worker.rs` | Python/torch worker. |
| Text-to-music (MusicGen small) | **native** | `audio_musicgen_candle.rs` | candle. |
| Audio-in / video-in LLMs | **contract only** | `av.rs` | No audio encoder feeding a text model. |
| Text classification (DistilBERT) | **native** | `media_safety_models.rs` | candle. |
| GPU | **partial** | `gpu_inference.rs` | One Q8 tensor offload via wgpu, experimental. Everything else CPU. |
| Convert: native `.nxm` v2 | **partial** | `compile_nxm_v2.rs` | Holds the model several times in RAM (real run F5); 600B-class models go through linked GGUF composites instead. |
| Dequantisation | **partial** | `nexus-ternary-kernels` | Scalar dequant on load and for f16; no SIMD path. |

## 2. Staged plan

Each stage is one or more small PRs, merged lowest number first after local tests. Each stage closes only with a
native run on a real model archived in `HistoryTest/runs/`. The Status column (added 2026-12-01 so the master roadmap
census can count these stages) summarises the progress log in section 4; the log holds the run links.

| Stage | Goal | Done when | Status |
|---|---|---|---|
| `NRT-1` Vision: Gemma 3 | SigLIP encoder + Gemma 3 projector in-process; PNG/JPEG image parts in `/v1/chat/completions` and `/api/chat`; image embeddings fed into the text model with bidirectional attention over the image block; vision tensors carried in `.nexus` (Ollama projector layer or `--mmproj`). | Gemma 3 4B `.nexus` describes real test pictures correctly, native, archived. | part done: Gemma 3 with PNG input native (2026-11-30); JPEG input native 2026-12-07 (zune-jpeg, size-capped; camera-size photo answered, 7/7). Open: pan-and-scan |
| `NRT-2` Real embeddings | Encoder-only forward (BERT / nomic-bert / embeddinggemma / Qwen3-Embedding pooling) instead of mean token rows; converter stops refusing those GGUFs and tags them `feature-extraction`. | Cosine ranking on a fixed retrieval set beats the old mean-row baseline, native, archived. | done: EmbeddingGemma and Qwen3-Embedding native 2026-11-30; BERT family (`bert`, `nomic-bert`, `NRT-2b`) native 2026-12-05. Open: cross-encoder rerank, nomic-bert-moe / Jina / ModernBERT |
| `NRT-3` Missing text architectures | DeepSeek-V2/V3 MLA (DeepSeek-Coder-V2 Lite first, then the 671B through sliced loads), LFM2 short-conv, Gemma 4 E2B/E4B and 26B MoE, Qwen3.5 Gated DeltaNet. | Each family answers a fixed question set correctly, native, archived. | part done: DeepSeek-V2/V3 MLA and MoE native (2026-11-30), 671B answers on the owner's PC (2026-12-01), Qwen3.5 Gated DeltaNet native (2026-12-01, 0.8B logits match a float64 reference to 1e-5; real 35B-A3B MoE answers natively on the owner's PC, 2026-12-02; its stray ".cw" is in the model file too, 2026-12-06), LFM2 short-conv native (2026-12-05, LFM2-350M logits match a float64 reference to 2e-6); Gemma 4 E2B/E4B native (2026-12-06, E2B logits match a float64 reference to 6.5e-7) and 26B-A4B MoE native (2026-12-06, synthetic layout matches the reference to 3.5e-6; the real 26B answers on the owner's PC with the same tokens as llama.cpp, 2026-12-06) |
| `NRT-4` Speed and scale | SIMD dequant and q4/q8 matvec, batched forward for Gemma/Phi variants, streaming `.nxm` v2 compile (fix F5). | Measured tokens/s and peak RSS before/after; 70B-class compile within RAM budget. | part done: batched MLA prefill (DeepSeek, 2026-12-01, 2.4-3.3x on V2-Lite), batched prefill for every Gemma 4 layout (E2B/E4B per-layer embeddings and KV-shared layers, 26B-A4B dense + experts; bit-identical, 2026-12-07) and a `Q4_0` multi-input AVX2 kernel (E2B sweep cycle 361 -> 144 s). Open: SIMD dequant on load, streaming `.nxm` v2 compile (F5), 70B-class compile run, real 26B prefill timing (PC) |
| `NRT-5` Vision: more families | Qwen2.5-VL / Qwen3-VL (dynamic resolution, M-RoPE), Ministral 3 / Pixtral, LLaVA-style CLIP projectors. | Same picture set, native, archived per family. | part done 2026-12-02: SmolVLM (`idefics3`) and Qwen2-VL (`qwen2vl_merger`, dynamic resolution, M-RoPE) native from GGUF + mmproj, soft tokens (and Qwen2-VL logits) match float64 references ([feature page](../features/native-vision.md)); Qwen2.5-VL / Qwen3-VL, Pixtral and LLaVA open |
| `NRT-6` Tool templates | Per-family native tool-call rendering and parsing (Llama 3.x JSON, Qwen `<tool_call>`, Mistral `[TOOL_CALLS]`, Harmony) with a real multi-turn tool loop test. | Tool-call success rate on a fixed task set per family, native, archived. | part done 2026-12-07: native call parsing for all four syntaxes, OpenAI tool-loop history, Hermes and Mistral token rendering; task set run on Qwen 2.5, Qwen3.5, Gemma 4 E2B, Voxtral ([feature page](../features/native-tool-calls.md)). Llama 3.x, Mistral 7B and gpt-oss scores: PC pass item 6 |
| `NRT-7` Diffusion breadth | SD 1.5 / SDXL schedulers and LoRA on candle; diffusers folders as `.nxm` components. | Fixed-seed pictures plus the safety gate, native, archived. | part done 2026-12-01: SD 2.1-base multi-step (DDIM, UniPC, guidance, negative prompt, step hook) native and wired into the image routes ([feature page](../features/native-multistep-diffusion.md)); SD 1.5 is off the licence allow-list and candle's SDXL lacks the add-embedding step, so those and LoRA remain |
| `NRT-8` Audio-in LLMs | Whisper-encoder style audio towers into a text model (Gemma 3n / Qwen2-Audio class). | Spoken-question test set, native, archived. | part done 2026-12-02: Voxtral Mini 3B (`voxtral` projector) listens natively from GGUF + mmproj; log-mel and soft tokens match a float64 reference; `input_audio` parts and `run --audio` ([feature page](../features/native-audio-input.md)); Qwen2-Audio, Ultravox, Gemma 3n audio and non-WAV formats open |
| `NRT-9` Native training: backward pass | Backward pass through the native engine's own layers (embeddings, attention with RoPE / GQA, RMSNorm, SwiGLU / GELU MLP, MoE router) for a frozen quantised base plus trainable LoRA adapters in f32; AdamW; gradient checks against finite differences. This is the kernel the network training plan's `NT-07` builds on. | Loss falls on a real small model (Qwen 2.5 0.5B class) and the adapter changes its answers on a held-out set, native, archived. | part done: dense models (2026-11-30) and DeepSeek-V2/V3 (`NRT-3b`) train natively (archived runs); other MoE families and Gemma layers open |
| `NRT-10` Slice-swept training | Training that never holds the whole model: the base is read slice by slice (the same sliced loads and sweep budget as inference), activations are checkpointed at slice edges and recomputed in the backward sweep, and a RAM / time budget stops or shrinks a step before it overloads the machine. Peers can hold different slices (pipeline stages) so a 600B-class base is trained by several machines together. | Adapter training on a model larger than free RAM, with measured peak RSS under the budget; then a two-node pipeline run in the lab, native, archived. | part done 2026-11-30: one machine (Qwen 2.5 7B under a 2.8 GB heap, archived run); the two-node pipeline run is open |
| `NRT-11` Adapter export and compression hand-off | Trained adapters leave the runtime as signed `.nxu` updates through `nxu::build_update`, with target names that pass `nxu::is_allowed_target` (DeepSeek MLA names `q_a_proj`, `q_b_proj`, `kv_a_proj_with_mqa`, `kv_b_proj` once the network plan adds them). The staged lossless compression itself (byte planes, delta against the last round, one pure-Rust entropy coder with decompression-bomb caps) is built by the network training plan on the wire side; this stage supplies real adapter updates to measure it on. | A real adapter from `NRT-9` / `NRT-10` signs, verifies and loads back bit-exact; sizes handed to the network plan, archived. | done 2026-12-07: a real Qwen 2.5 0.5B adapter (f32 and bf16) signs, verifies and loads back bit-exact (same factors, deltas and logits), `.nxz` packing round-trips; sizes in the network design 17.2 ([run](../../HistoryTest/runs/2026-12-07_205935Z_runtime-adapter-export_d763703/RUN.md)). DeepSeek MLA target names wait on the network plan's allow-list |

### Training notes (added 2026-11-30 at the owner's request)

The owner asked for real, live training of 600B-class models over the STUN peer network, with layered lossless
compression and safe execution through dynamic slice sweeping. What is realistic, stated plainly so the plan does not
over-promise:

- **What can be trained:** adapters (LoRA) on a frozen 600B base, sliced across machines, are feasible. Full-weight
  training of a 600B model over the internet is not: one step moves terabytes of gradients and optimiser state, far
  beyond home links, and compression cannot close a gap of that size. The plan therefore trains adapters and keeps the
  base frozen and quantised.
- **Where the time goes:** in pipeline training across peers each micro-batch crosses every slice boundary twice
  (activations forward, gradients back), so latency, not bandwidth, sets the speed. Large micro-batches and several
  in flight at once hide it; the sweep budget sets how many a machine can hold.
- **Layered compression:** running the same lossless coder twice gains almost nothing, because the first pass already
  removes the redundancy it can see. The gain comes from different stages in a row: first reshape the data so it is
  predictable (byte planes of the floats, deltas against the last shared version), then entropy-code it once. The
  network training plan builds that codec on the wire side; `NRT-11` hands it real adapters. Lossy steps (lower rank, quantisation of updates) are separate, opt-in, and belong to the
  aggregation rules of the network plan.
- **Safety:** training uses the same slice sweep, RAM / disk budgets and growth caps as inference; a step that would
  pass the budget is refused before it starts, and a user request preempts background training (already the rule for
  the passive trainer).
- **Division of work** (agreed with the network training thread 2026-11-30): this plan owns the runtime pieces
  (backward pass, slice-swept training, `.nxu` export). The wire side (lossless transport compression, delta
  encoding, STUN reach, peer roles, `.nxu` format, aggregation, consent) is the
  [network training roadmap](NETWORK-TRAINING-ROADMAP.md) (`NT-07`, `NT-08` and later).

Owner follow-ups queued after this plan: desktop app end to end on the native runtime; benchmarks of the desktop's
incremental sweep and the other new execution modes; hardening plus full desktop test runs in the cloud and on the
owner's PC.

### Later full PC pass (owner 2026-12-07: PC runs paused, one full local pass of everything later)

Run 2026-12-07 ([`2026-12-07_114551Z_runtime-pc-pass_ec2e41a`](../../HistoryTest/runs/2026-12-07_114551Z_runtime-pc-pass_ec2e41a/RUN.md)): items 1-3 done and passed (click-through 4/4; E2B sweep all seven configurations, 26B reduced 6/6; the 26B template does open an empty thought channel and the runtime keeps it). Item 4 (full click-through) stays for the hardening pass.

Checks this thread needs in that pass, all CPU only, on the A: drive:

1. Desktop click-through on Windows with the 2026-12-07 checks:
   `--only "Chat (direct load):,Runtime › Retrieval:"` with a newly native GGUF (Gemma 4 E2B or Qwen 3.5 0.8B).
2. `tests/real/runtime/sweep_bench_http.py`, all seven configurations, with Gemma 4 26B-A4B
   (`A:\nexus-tests\g4\models`) through `nexus-runtime serve`: the accuracy hypotheses EXP-SWP-01/02/06 on real
   documents (the cloud box is too slow for a model that size).
3. Gemma 4 26B-A4B chat prompt: check whether its GGUF template opens an empty thought channel, and that it still
   answers Paris / 42 / Jupiter with the template-following prompt (e158430).
4. Full desktop click-through (all checks) on the native runtime, the hardening pass's PC half.
5. Gemma 4 26B-A4B prompt speed, batched vs token by token (`NEXUS_BATCHED_FORWARD=0`), with `NEXUS_LAYER_PROFILE=1`
   on a 500- and a 2,000-token prompt, and the Paris / 42 / Jupiter answers unchanged (2026-12-07 `NRT-4` change).
6. `NRT-6` tool task set (`tests/real/runtime/tool_loop_bench.py`) on the families too big for the cloud box:
   a Llama 3.1/3.2 instruct GGUF, Mistral 7B Instruct v0.3 (Mistral `[TOOL_CALLS]` tokens), gpt-oss 20B (Harmony),
   and Gemma 4 26B-A4B; record the score per family beside the cloud results.
7. Leftover rows of the Rubik's Cube / mid-prompt plans (added 2026-12-08, owned by this thread):
   `RCR-7` slice-swept serving under a RAM cap below the model size (DeepSeek V2-Lite with a job-object / memory
   limit, then the 671B on A:): disk bytes per token per session with 1, 2 and 4 sessions; `MPI-11` and `MPX-4` the
   proxy's labelled restart and follow-up / context paths against the PC's real Ollama (compatibility check only).
8. Format checks are listed in [NATIVE-FORMAT-LOADING-PLAN.md](NATIVE-FORMAT-LOADING-PLAN.md) section 9 (K-quant
   default-on, desktop model fingerprint select, FP8 full chat + a 7B GPTQ / AWQ load).

## 3. Security

- All model files and all request bodies (images included) are untrusted input. Every new decoder and encoder
  validates sizes and shapes before allocating (CWE-20, CWE-400, CWE-409, CWE-190), refuses unknown layouts by name
  rather than computing something else (CWE-754), and never echoes paths or user text into errors (CWE-209).
- No new code path executes model content; weights are data (GGUF, safetensors, `.nexus`), never pickle (CWE-502).
- New third-party crates are pinned exactly and checked against OSV / RustSec before they are added (CLAUDE.md §2).

## 4. Progress log

- 2026-12-07: `NRT-6` part done: native call syntaxes parsed for Mistral (`[TOOL_CALLS]` v3 and v11), Llama 3.1 (`<function=..>`, `<|python_tag|>`), Harmony (`to=functions.x`), all through the allow-list, `tool_choice` and schema checks; OpenAI tool loops accepted (assistant `content: null` + `tool_calls`, which was refused before); Hermes history calls use the tag tokens; Voxtral renders Mistral's own tool tokens. Task set: Qwen 2.5 0.5B, Qwen3.5 0.8B and Gemma 4 E2B 5/5 calls and 4/4 loop answers, Voxtral Mini 1/5 ([`2026-12-07_223048Z_runtime-tool-bench_3ba26a2`](../../HistoryTest/runs/2026-12-07_223048Z_runtime-tool-bench_3ba26a2/RUN.md)); unit [`220317Z`](../../HistoryTest/runs/2026-12-07_220317Z_runtime-tool-calls_3ba26a2/RUN.md), real loop [`220317Z-2`](../../HistoryTest/runs/2026-12-07_220317Z_runtime-tool-calls_3ba26a2-2/RUN.md). Llama 3.x / Mistral 7B / gpt-oss scores: PC item 6.
- 2026-12-07: `NRT-1` JPEG pictures: `decode_image_rgb` decodes baseline and progressive JPEG with the pinned `zune-jpeg` (size caps before any pixel buffer, decoder panics caught). Gemma 3 4B names the bee in a 17.9 MP camera JPEG through both chat APIs; the earlier six checks still pass ([`2026-12-07_214024Z_runtime-vision_d5f8010`](../../HistoryTest/runs/2026-12-07_214024Z_runtime-vision_d5f8010/RUN.md)).
- 2026-12-07: `NRT-11` done: `tests/nrt11_adapter_export.rs` trains a LoRA (synthetic base, then real Qwen 2.5 0.5B), exports it as a signed `.nxu` in f32 and bf16, and checks that the verifier's factors equal the exported bytes, that the overlay loaded from the `.nxu` has the same delta matrices and gives bit-identical logits to the in-process adapter, and that `.nxz` codec 1 and codec 2 unpack to the exact bytes (a corrupted `.nxz` or a wrong declared hash is refused). Sizes: f32 17.6 MB -> 14.8 MB, bf16 8.8 MB -> 6.0 MB; the round delta was slightly larger than codec 1 on a real adapter two steps later ([`2026-12-07_205935Z_runtime-adapter-export_d763703`](../../HistoryTest/runs/2026-12-07_205935Z_runtime-adapter-export_d763703/RUN.md)); handed to the network design, section 17.2.
- 2026-12-07: `NRT-4` the Gemma 4 26B-A4B layer (dense GeGLU + routed experts, `pre_ffn_norm_2`) runs through the batched pass too (`batch_gemma4_moe_ffn`: dense branch and router shared across the batch, experts grouped expert-major, each token sums its experts in its own routing order). On the synthetic 26B layout the batched chain gives bit-identical logits to the token path and the same matvec / expert counters ([`2026-12-07_205929Z_runtime-gemma4-batched_d763703`](../../HistoryTest/runs/2026-12-07_205929Z_runtime-gemma4-batched_d763703/RUN.md)). The real 26B prefill speed is a PC check (item 5 below).
- 2026-12-07: `NRT-4` batched prefill for Gemma 4 E2B/E4B (per-layer embeddings and KV-shared layers), bit-identical to the token path on the real E2B ([`2026-12-07_080505Z_runtime-gemma4-batched_4a76a44`](../../HistoryTest/runs/2026-12-07_080505Z_runtime-gemma4-batched_4a76a44/RUN.md)). It first gained only 11% on a 1,999-token sweep cycle ([`2026-12-07_080600Z_runtime-gemma4-batched_4a76a44`](../../HistoryTest/runs/2026-12-07_080600Z_runtime-gemma4-batched_4a76a44/RUN.md)) because only `Q8_0` had a multi-input kernel ([profile](../../HistoryTest/runs/2026-12-07_082811Z_runtime-gemma4-batched_aab3da4/RUN.md)); a `Q4_0` multi-input kernel (each block decoded once for up to 8 tokens, bit-identical) took a 146-token prompt from 19.3 s to 10.3 s and the 1,999-token sweep cycle from 361 s to 144 s ([`2026-12-07_085654Z_runtime-gemma4-batched_cfd17d0`](../../HistoryTest/runs/2026-12-07_085654Z_runtime-gemma4-batched_cfd17d0/RUN.md)) ([`2026-12-07_083516Z_runtime-q4-multi_1e5f2d5`](../../HistoryTest/runs/2026-12-07_083516Z_runtime-q4-multi_1e5f2d5/RUN.md), kernels 58 and runtime library 968 tests pass).
- 2026-11-30: audit written; `NRT-1` started (converter half handed over from the "Replace mock features" thread).
- 2026-11-30: `NRT-1` done for Gemma 3 (PNG): real run [`2026-11-30_071932Z_runtime-vision_d81e3f5`](../../HistoryTest/runs/2026-11-30_071932Z_runtime-vision_d81e3f5/RUN.md), 6 passed. JPEG input and pan-and-scan remain open. Feature page: [`features/native-vision.md`](../features/native-vision.md).
- 2026-11-30: `NRT-2` done for decoder-family embedders (EmbeddingGemma, Qwen3-Embedding): real run [`2026-11-30_074833Z_runtime-embeddings_4bf28a3`](../../HistoryTest/runs/2026-11-30_074833Z_runtime-embeddings_4bf28a3/RUN.md), recall@1 1.0 for both vs 0.6875 for the old baseline. BERT family (`NRT-2b`) remains. Feature page: [`features/native-embeddings.md`](../features/native-embeddings.md).
- 2026-12-05: `NRT-3` LFM2 done: gated short-conv layers native; LFM2-350M Q8_0 token ids equal Hugging Face `tokenizers`, logits match an independent float64 reference to 2.1e-6 of the range on 6- and 23-token prompts, completion and chat answer Paris ([`232729Z`](../../HistoryTest/runs/2026-12-05_232729Z_runtime-lfm2_abbba27/RUN.md), [`232734Z`](../../HistoryTest/runs/2026-12-05_232734Z_runtime-lfm2_abbba27/RUN.md)). ChatML templates that open with `{{bos_token}}` now get BOS (without it LFM2 answered with code fences). Weights fetched for testing on the owner's licence decision.
- 2026-12-05: `NRT-2b` done: `bert` and `nomic-bert` GGUFs run natively (WordPiece tokenizer, bidirectional post-LN encoder). nomic-embed-text matches an independent float64 reference (ids identical, worst cosine 0.999999, [`201713Z`](../../HistoryTest/runs/2026-12-05_201713Z_runtime-embed_8576f21/RUN.md)); all-MiniLM-L6-v2 matches a reference from the Hugging Face F32 weights (F16 0.9999995 [`201728Z`](../../HistoryTest/runs/2026-12-05_201728Z_runtime-embed_8576f21/RUN.md), Q8_0 0.99963 [`201729Z`](../../HistoryTest/runs/2026-12-05_201729Z_runtime-embed_8576f21/RUN.md)); through the server both reach recall@1 1.0 on the 16-pair set ([`201737Z`](../../HistoryTest/runs/2026-12-05_201737Z_runtime-embed_8576f21/RUN.md)).
- 2026-11-30: `NRT-9` to `NRT-11` added at the owner's request: native training (backward pass, LoRA), slice-swept training for models larger than RAM or split across peers, and adapter export as `.nxu`; the staged lossless compression codec is built by the network training plan.
- 2026-11-30: `NRT-9` done for dense models: real run [`2026-11-30_090328Z_runtime-training_b9bae9a`](../../HistoryTest/runs/2026-11-30_090328Z_runtime-training_b9bae9a/RUN.md), Qwen 2.5 0.5B learns a new fact natively and keeps unrelated knowledge (replay rows needed; the run without them is archived as a fail). Feature page: [`features/native-training.md`](../features/native-training.md).
- 2026-11-30: `NRT-10` done for dense models on one machine: real run [`2026-11-30_094931Z_runtime-training_1860ed7`](../../HistoryTest/runs/2026-11-30_094931Z_runtime-training_1860ed7/RUN.md), Qwen 2.5 7B (29 GB as resident f32) trained on a 15 GB machine at 2.8 GB heap with the same results as resident training. Multi-peer pipelines wait for the network plan's transport; the 600B DeepSeek needs MLA and MoE in the trainer (`NRT-3`).
- 2026-11-30: `NRT-3` DeepSeek part done for inference: real run [`2026-11-30_111150Z_runtime-deepseek_50a3439`](../../HistoryTest/runs/2026-11-30_111150Z_runtime-deepseek_50a3439/RUN.md), DeepSeek-Coder-V2-Lite (16B MoE, MLA) answers five fixed checks natively; native logits equal the candle-transformers DeepSeek-V2 reference within 1e-6 of the logit range (20/20 positions); the DeepSeek pre-tokenizer matches the Hugging Face ids on 15 texts. Earlier runs with too-short answer limits are kept with notes. Next: DeepSeek in the trainer, then the 671B on the owner's PC. [Feature page](../features/native-deepseek.md).
- 2026-11-30: `NRT-3b` DeepSeek in the trainer: MLA (expanded form) and DeepSeek MoE (engine routing, differentiable weights, shared experts adapted, routed experts frozen and read on demand). Exactness [`2026-11-30_210731Z_runtime-deepseek-train_dac2058`](../../HistoryTest/runs/2026-11-30_210731Z_runtime-deepseek-train_dac2058/RUN.md): trainer equals the engine on synthetic V2 / V3 and on the real Coder-V2-Lite cut (4.6e-5 of a 39.5 logit range, 19/19 tokens). Real training on DeepSeek-Coder-V2-Lite, swept under 4000 MiB (peak heap 3.1 GB): [`2026-11-30_224241Z_runtime-deepseek-train_dac2058`](../../HistoryTest/runs/2026-11-30_224241Z_runtime-deepseek-train_dac2058/RUN.md), held-out loss 2.79 -> 0.079, 3 of 4 held-out answers give the exact fact, the 4th says "The blue otter represents NEXUS." (no name), France kept; 5 of 6 checks, recorded as fail. Adapter rank 8: 6.9 M parameters, 13.8 MB BF16.
- 2026-12-01: the 671B DeepSeek-V3 generates natively on the owner's PC, [`2026-12-01_001000Z_runtime-deepseek-671b_d7a2639`](../../HistoryTest/runs/2026-12-01_001000Z_runtime-deepseek-671b_d7a2639/RUN.md): the fused Q4_0 split GGUF (9 shards, 377.8 GB) loads directly with all 45,395 tensors in place, and answers Paris and 144; 141 to 172 s to the first token (prefill about 11 s per prompt token from disk), 9 to 12 s per token after, 2 GB private memory. Next for this model: faster prefill (batched MLA, `NRT-4`), and a 671B LoRA step.
- 2026-12-01: 671B prefill from disk, [`2026-12-01_144858Z_runtime-deepseek-671b_169dfa6`](../../HistoryTest/runs/2026-12-01_144858Z_runtime-deepseek-671b_169dfa6/RUN.md): a parallel page-in prefetch made it slower (472 s vs 346 s batched to the first token), and batched stays slower than token by token on a model larger than RAM. Prefetch is now opt-in and such models prefill token by token. Faster 671B prefill needs fewer bytes read (expert caching across layers, or keeping hot experts resident), not more readers.
