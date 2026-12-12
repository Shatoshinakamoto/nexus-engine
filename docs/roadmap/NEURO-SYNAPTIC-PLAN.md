# Nexus Neuro-Synaptic Runtime (NNSR) and `.nxn` container: applicability map, goals and tasks

Started 2026-11-30 at the owner's request. Source design:
[`nexus_neuro_synaptic_omnimodal_runtime_nxn_format_specification.md`](../architecture/rubiks-cube-runtime/nexus_neuro_synaptic_omnimodal_runtime_nxn_format_specification.md)
(the "spec" below). The spec builds on the Rubik's Cube runtime, which has its own plan in
[`RUBIKS-CUBE-RUNTIME-PLAN.md`](RUBIKS-CUBE-RUNTIME-PLAN.md) (ids `RCR-<n>`). Native loading of other model formats
is a third plan owned by the "Load other model formats natively" work.

Ids in this plan: tasks `NNS-<n>`, mechanisms `NNS-M<n>`, decisions `NNS-D<n>`, goals `NNS-G<n>`, security rules
`NNS-SR-<n>`. They never contain `F-NN` (the coverage audit matches feature ids by substring).

Same rule as [`NATIVE-RUNTIME-PLAN.md`](NATIVE-RUNTIME-PLAN.md): a task is **done** only when a native NEXUS run on a
real model file is archived in `HistoryTest/`, with quality measured against the same model with the mechanism off.
A speed number without a quality number does not count.

---

## 1. What the spec asks for, and what is realistic

The spec proposes seven mechanisms on top of the Rubik's Cube slice lattice. Each is real research with published
results, but several numbers in the spec are targets, not measurements. This plan keeps the mechanisms and replaces
the numbers with measurements we take ourselves.

| Id | Mechanism (spec name) | What it means in engineering terms | Closest published work (for reading, not yet reproduced here) | Honest expectation |
|---|---|---|---|---|
| `NNS-M1` | Threshold-gated sparse execution (action potentials) | Skip the parts of a matrix product whose input activations are small. | Training-free activation sparsity (TEAL, 2024), CATS (2024), Deja Vu contextual sparsity (2023), PowerInfer hot/cold neurons (2023), "ReLU strikes back" (2023). | Training-free on SwiGLU/GeGLU models: the authors report roughly 40 to 50 % activation sparsity with small quality loss. The spec's "70 to 92 %" fits ReLU models or models fine-tuned to be sparse, not today's SwiGLU models as shipped. |
| `NNS-M2` | Lateral inhibition (top-K winner-take-all) | Keep only the strongest K blocks / neurons / heads / experts per token. | MoE top-k routing (already native), head pruning, top-k activation sparsity. | Already true for MoE experts. For dense FFNs it is the structured form of `NNS-M1` (block top-K), which this plan builds first. |
| `NNS-M3` | Predictive-coding delta bus | Reuse cached work when the input barely changed: prompt prefixes, video frames, diffusion steps, silent audio. | Prompt prefix caching (already native), DeepCache (diffusion U-Net feature reuse across steps, 2024), Eventful Transformers (token reuse across video frames, 2023), DeltaCNN (2022). | Large wins where inputs repeat (diffusion steps, video, streaming audio, re-sent chat history). Little for single-shot text decode, where every token is new. |
| `NNS-M4` | Thalamic router (`ThalamusMux`) | One event-driven ingestion queue for text, image, audio, video and tool packets that wakes only the components a packet needs. | Existing `capability_router.rs` + Rubik's Cube scheduler. | An engineering refactor of routing and wake-up, not a model change. Saves idle CPU and RAM, not FLOPs per token. |
| `NNS-M5` | Myelinated reflex paths | Cache and fuse paths that repeat: n-gram / prompt-lookup drafts, fused kernels for hot layers, tool-intent shortcuts. | Speculative decoding (already native in `speculative.rs`), prompt lookup decoding, kernel fusion. | Real, incremental speed-ups. The spec's "sub-millisecond for routine intents" holds only for exact cached answers. |
| `NNS-M6` | Three-factor Hebbian / STDP plasticity | Fast, local weight changes during a session, gated by a reward or error signal. | Fast weights, Hebbian meta-learning; native LoRA training already exists (`NRT-9`). | Research grade for transformer LLMs: no published result shows STDP beating a few LoRA steps on a pretrained LLM. Built behind a flag, measured against LoRA, never on by default. |
| `NNS-M7` | Elastic precision (graceful degradation) | Under RAM / heat / latency pressure, raise thresholds and use lower-precision copies of cold slices. | Mixed-precision serving, the existing memory arbiter. | Useful on small machines. Needs a second, lower-precision copy of the affected tensors on disk. |

Two spec claims are wrong as written and are corrected here:

1. **"Existing models run seamlessly ... without requiring retraining"** (Iron Law 6). Gating runs on existing models
   without retraining, but quality drops as sparsity rises. Every gate therefore ships **off by default**, with a
   measured quality-versus-speed table per model family, and the `.nxn` profile (section 5) stores the thresholds that
   were measured to be safe for that exact model.
2. **"64-byte cache-aligned header"** (spec 6.2). The fields listed end at `0x0080`, so the header is 128 bytes (two
   cache lines). It also has no section lengths, no hashes and no version field, which a loader needs to bounds-check
   and verify sections. Section 5 below fixes the layout.

---

## 2. Applicability by model architecture

Usefulness: **High** (clear, measurable win expected), **Med** (win in some workloads), **Low** (little to gain),
**n/a** (does not apply). "Where" names the file and function that would change. Architectures are the ones the
native runtime runs or plans to run ([`NATIVE-RUNTIME-PLAN.md`](NATIVE-RUNTIME-PLAN.md) section 1).

### 2.1 Summary matrix

| Architecture family (examples) | M1 gate | M2 top-K | M3 delta reuse | M4 router | M5 fast path | M6 plasticity | M7 elastic precision |
|---|---|---|---|---|---|---|---|
| Dense SwiGLU / GeGLU decoder LLMs (Llama, Qwen 2/2.5/3, Mistral, Phi-3/4, Gemma 1-4, Granite 3, GLM-4) | **High** (FFN down projection first, then all projections) | **High** (block top-K in FFN) | Med (prefix reuse exists; layer-skip on repeated context) | Med | **High** (spec decode, prompt lookup) | Low (research) | Med |
| ReLU / ReLU-fied decoder LLMs (OPT, older Falcon, ReLU-fine-tuned Llama) | **High** (naturally 80 %+ zeros) | **High** | Med | Med | High | Low | Med |
| Sparse MoE (Mixtral, Qwen3-MoE, gpt-oss, Granite 4 Tiny, grown MoE) | High (inside each chosen expert) | Already native (expert top-k); Med for adaptive k | Med | Med | High (expert hot/cold cache) | Low | **High** (cold experts at lower precision) |
| DeepSeek-V2/V3 (MLA + MoE, up to 671B) | High (experts) | Native routing; Med adaptive k | Med (latent KV already compact) | Med | High | Low | **High** (671B on a home PC is bound by expert reads) |
| SSM / hybrid (Mamba, Mamba-2, Granite 4 hybrid; LFM2, Gated DeltaNet planned) | Med (gate on in/out projections; the scan itself is dense) | Low | **High** for streaming (state carries context; skip on unchanged chunks) | Med | Med | Low | Med |
| Encoder-only text (BERT, nomic-bert, ModernBERT, EmbeddingGemma, Qwen3-Embedding, DistilBERT classifier) | Med (one pass per input, GELU FFN) | Med | **High** for re-embedding near-identical documents (chunk-level cache keyed by hash) | Low | Med (embedding cache) | n/a | Low |
| Vision encoders (SigLIP in Gemma 3, ViT safety model, CLIP) | Med (FFN) | **High** (token pruning / merging of background patches) | **High** for video frames (reuse unchanged patch tokens) | High (sensory packet) | Med | n/a | Low |
| Vision-language models (Gemma 3 now; Qwen-VL, Pixtral, LLaVA planned) | High (text side as dense LLM) | High (image token pruning) | **High** (image embeddings cached by image hash; video frame deltas) | **High** (two modalities in one request) | High | Low | Med |
| Diffusion U-Net (SD-Turbo now; SD 1.5, SDXL planned) | Med | Med (token merging in attention) | **High** (feature reuse across denoising steps, DeepCache-style; unchanged regions in image-to-image and inpainting) | Med | Med (cached text encoder output per prompt) | n/a | Med |
| Diffusion transformers (FLUX, SD3 MMDiT; planned) and video diffusion | Med | Med | **High** (step-to-step block reuse; frame-to-frame reuse in video) | Med | Med | n/a | Med |
| VAE decoder / encoder (all latent diffusion) | Low | Low | Med (tiled decode, skip unchanged tiles in edits) | Low | Low | n/a | Low |
| Speech-to-text, Whisper encoder-decoder | Med (decoder FFN) | Low | **High** (skip silent windows via VAD; overlapping streaming windows) | **High** (audio packets) | Med | n/a | Low |
| Voice activity detection (`speech_vad.rs`) | n/a (already the "gate" for audio) | n/a | n/a | **High**: it becomes the audio receptor that wakes Whisper | n/a | n/a | n/a |
| Text-to-music, MusicGen (codec LM + EnCodec) | High (LM side as dense decoder) | Med | Med (repeated bars) | Med | Med | n/a | Med |
| Text-to-speech, Piper (external GPL process) and kNN-VC (external) | n/a (not in process by design) | n/a | Low (cache synthesized phrases) | Med (router can start/stop the worker) | Low | n/a | n/a |
| Ternary / BitNet-style `.nexus` tensors | Med (adds on top; zero inputs skip groups) | Med | Med | Med | Med | n/a | n/a (already lowest precision) |
| Tool / function calling (`tool_calls.rs`) | n/a | n/a | Med (cache tool results by arguments when the tool says it is pure) | **High** (tool feedback is a packet type) | **High** (reflex path for a repeated intent, still through the allowlist) | Low (reward signal from tool success, research) | n/a |

### 2.2 Where each mechanism is implemented (per family)

**Dense decoder LLMs** (`crates/nexus-runtime/src/engine.rs`)
- `NNS-M1`/`M2`: `run_dense_mlp_block` (gate the SwiGLU/GeGLU output before `down_proj`, block-skip kernel); later the
  inputs of `q/k/v/o_proj` and `gate/up_proj` (needs a column-major copy or a predictor, see `NNS-5`). Kernels in
  `crates/nexus-ternary-kernels/src/simd.rs` (block-masked Q8_0 / Q4_0 / F16 / F32 matvec).
- `NNS-M3`: `PrefixCache` (exists); layer-output reuse when a re-sent conversation matches a cached prefix.
- `NNS-M5`: `speculative.rs` (exists), prompt-lookup drafts, fused hot-layer kernels.
- `NNS-M6`: `lora_overlay.rs` / `lora_train.rs` hold the plasticity overlay (same `.nxu` signing path).
- `NNS-M7`: `memory_arbiter.rs` + `tier_plan` pick a lower-precision copy of a cold slice.

**MoE and DeepSeek** (`engine.rs` `run_sparse_moe_block`, `route_experts`, `run_mla_attention_block`)
- `NNS-M1` inside each selected expert (same kernel as dense). `NNS-M2` adaptive top-k: drop the k-th expert when its
  router weight is below a threshold. `NNS-M7`: cold experts kept at lower precision in the sliced 671B composite
  (`big_model.rs`, `composite_v21.rs`). Expert hot/cold statistics are the first content of the `.nxn` profile.

**SSM / hybrid** (`engine.rs` `run_mamba_ssm_block`, `run_mamba2_block`)
- `NNS-M1` on `in_proj` / `out_proj` only. `NNS-M3`: for streaming input, keep the SSM state and skip chunks whose
  input embeddings match the previous chunk (exact match first, then within a tolerance with a measured quality cost).

**Encoders and embeddings** (`engine.rs` `embed_text`, `embed_rerank.rs`, `media_safety_models.rs`)
- `NNS-M3`: content-hash cache of embeddings (exact reuse, no quality cost). `NNS-M1` in the encoder FFN.

**Vision and VLMs** (`vision_gemma3.rs`, `vision_input.rs`, `engine.rs` `forward_embeddings_block`)
- `NNS-M3`: cache image embeddings by image SHA-256 (exact); for video, patch-level reuse when a patch changed less
  than a threshold (Eventful Transformers style, measured). `NNS-M2`: prune low-attention image tokens before the text
  model. `NNS-M4`: the image is a sensory packet routed to the vision encoder only when present.

**Diffusion** (`image_diffusion_candle.rs`, `image_produce.rs`, `image_video_production_backend.rs`)
- `NNS-M3` is the main win: reuse deep U-Net / DiT block outputs across adjacent denoising steps and recompute only
  shallow blocks (DeepCache-style), and recompute only masked regions in inpainting. Implemented as a step cache around
  the candle U-Net forward, measured with fixed-seed pictures (the safety gate stays on). SD-Turbo runs one to four steps,
  so the gain appears with SD 1.5 / SDXL / FLUX at 20+ steps (`NRT-7`).

**Speech and audio** (`speech_asr_candle.rs`, `speech_vad.rs`, `audio_musicgen_candle.rs`, `voice_session.rs`)
- `NNS-M4` + `NNS-M3`: VAD becomes the audio receptor; Whisper runs only on voiced windows; streaming windows reuse the
  overlap. MusicGen's LM side takes `NNS-M1` like a dense decoder.

**Router and tools** (`capability_router.rs`, `capability_graph.rs`, `serving.rs`, `tool_calls.rs`)
- `NNS-M4` `ThalamusMux`: one bounded event queue per session with typed packets (text, image, audio, video, tool
  result); wakes the component a packet needs; nothing polls. Built on the Rubik's Cube scheduler (`RCR-*`), not beside it.

---

## 3. Applicability by model file format

The NNSR mechanisms act on tensors in memory, so they work for any format the native runtime can load. What differs
is where the per-model **profile** (thresholds, hot/cold statistics, predictors) is stored. Decision `NNS-D1`
(section 6): the profile lives in a separate signed `.nxn` file that names the base model by SHA-256, not inside the
weight file.

| Format | Loaded natively today | NNSR runs on it | Where the `.nxn` profile attaches | Notes |
|---|---|---|---|---|
| `.nexus` v1 | yes (`NexusFile`) | yes (first target) | sidecar `model.nexus.nxn`, base digest = manifest payload SHA-256 | All gate work starts here. |
| `.nxm` v2 (8 segments, page aligned) | yes | yes | sidecar, or a new optional segment once `NNS-D2` is decided | Merkle root gives a stable base id. |
| Composite `.nxm` v2.1 (linked GGUF parts, 600B class) | yes (sliced loads) | yes, per part | one profile per composite, rows keyed by part digest | Expert hot/cold stats matter most here. |
| SafeTensors-NX | yes | yes | sidecar | |
| GGUF | through conversion (the native loader refuses raw GGUF by design today); direct loading is the formats thread's work | after conversion / direct load | sidecar keyed by GGUF file SHA-256 | Profile keys must use the canonical tensor names, not GGUF names. |
| Hugging Face safetensors (+ diffusers folders) | conversion; candle loads them for diffusion / Whisper / MusicGen | yes for the candle back ends (step cache, VAD gating) | sidecar keyed by the folder manifest digest | |
| PyTorch pickle `.bin` / `.pt` | never in process (sandbox converter only, `UNX-D5`) | only after sandboxed conversion | n/a | Pickle stays refused. |
| ONNX, other formats | planned by the formats thread | when that loader lands | sidecar | |
| `.nxu` (signed update / adapter) | yes | n/a (it is a delta) | plasticity overlays (`NNS-M6`) are exported as ordinary `.nxu` | Reuses `nxu::build_update` and its verifier. |
| `.nxn` (new) | `NNS-6` | n/a | it is the profile | Data only: no code, no templates, no pickles. |

---

## 4. Goals

| Goal | Statement | Measured by |
|---|---|---|
| `NNS-G1` | Dense and MoE text models decode faster on CPU with an opt-in gate, at a known quality cost. | Tokens/s and perplexity / greedy agreement versus gate off, per family, archived. |
| `NNS-G2` | Repeated inputs cost (almost) nothing: identical images, documents, prompt prefixes, silent audio, diffusion steps. | Hit rate and saved time per workload, exact-reuse first (no quality cost). |
| `NNS-G3` | One event-driven router for every modality, with no polling and no component loaded until a packet needs it. | Idle CPU near zero; RSS of an idle server with all back ends registered. |
| `NNS-G4` | A signed, data-only `.nxn` profile that stores measured safe thresholds and hot/cold statistics per model. | Round-trip, fuzzed parser, signature and base-digest checks. |
| `NNS-G5` | Large MoE models (DeepSeek 671B) run with cold experts at lower precision under a RAM budget. | Peak RSS and tokens/s on the owner's PC (A:), quality on the fixed question set. |
| `NNS-G6` | Plasticity research path: compare three-factor Hebbian fast weights against a few LoRA steps on the same correction task. | Same held-out set as `NRT-9`; adopted only if it wins. |

---

## 5. The `.nxn` container, corrected layout (proposal for `NNS-6`)

Changes from the spec, each for a reason:

- **Profile, not weights** (`NNS-D1`). The spec puts weights, profile and a writable plasticity arena in one file.
  A writable region inside a signed file breaks the signature on the first write (CWE-345, NIST SI-7), and duplicating
  the weights wastes disk. So: `.nxn` holds sections 1 to 4 of the spec (modality map, thresholds, predictors, fast-path
  tables) and names the base weights by digest; the weights stay in the `.nexus` / `.nxm` file; plasticity (section 5
  of the spec) is a separate `.nxu` overlay, signed when it is saved.
- **Header is 128 bytes** and carries a format version, the section count and a section table with offset, length,
  kind and SHA-256 per section, so the loader can bounds-check every section before reading it (CWE-125, CWE-190).
- **Little endian, `#[repr(C)]` plain data**, parsed by copying into owned structs (no pointer casts on untrusted bytes).
- **Signature**: the same ECDSA P-256 + JCS scheme as `.nxm` / `.nxu` (`crypto_p256_jcs.rs`), over the header and
  section digests.
- **Caps**: file size, section count, column count, table rows; unknown section kinds are refused, not skipped.

```text
offset  size  field
0x00    8     magic            "NXN\x01\0\0\0\0"
0x08    2     version_major    1
0x0A    2     version_minor    0
0x0C    4     flags            bit 0 gate, bit 1 predictive, bit 2 fast-path, bit 3 plasticity-overlay-expected
0x10    32    base_sha256      digest of the base weight payload this profile was measured on
0x30    16    profile_uuid     lineage id (links .nxu overlays)
0x40    4     section_count    <= 16
0x44    4     header_crc32     corruption check only (the signature is the security control)
0x48    56    reserved         must be zero
0x80    ...   section table: section_count x { kind u32, reserved u32, offset u64, length u64, sha256 [32] } (56 B each)
...           sections (64-byte aligned): 1 cortical/modality map, 2 thresholds, 3 predictors, 4 fast-path tables,
              5 hot/cold expert statistics (new), 6 signature envelope
```

---

## 6. Decisions

The owner asked threads to take the recommended option and keep moving; each decision can be reversed later.

| Id | Question | Decided (2026-11-30) | Why |
|---|---|---|---|
| `NNS-D1` | Weights inside `.nxn` or profile-only sidecar? | Profile-only sidecar; plasticity as `.nxu` overlay. | Signature integrity, no duplicated weights, reuses the `.nxu` verifier. |
| `NNS-D2` | Also allow the profile as an optional `.nxm` segment? | Later, after `NNS-6` ships; sidecar first. | Avoids changing the `.nxm` v2 layout now. |
| `NNS-D3` | Gate default on or off? | Off everywhere; a model's `.nxn` profile may suggest a level the user then turns on. | Quality drops with sparsity; no silent quality change. |
| `NNS-D4` | First gate shape: unstructured or block-structured? | Block top-K over 32-wide blocks of the FFN intermediate. | Quantised weights are stored in 32-wide blocks, so only whole skipped blocks save memory reads. |

---

## 7. Tasks

Each task is one or more small PRs, merged lowest number first after local tests, and closes with an archived
native run. "Depends" lists other tasks, `RCR-*` (Rubik's Cube plan) and `NRT-*` (native runtime plan) ids.

| Task | What | Where | Depends | Done when | Status |
|---|---|---|---|---|---|
| `NNS-0` | Activation-energy profiler: histogram of FFN block energies, plus an element-level measurement mode, to see how sparse real models are before choosing a design. | `neuro_gate.rs`, `tests/nns_gate.rs` | none | Measured on a real model, archived. | **done** 2026-11-30 (section 7.1) |
| `NNS-1` | Block top-K / threshold gate on the dense FFN `down_proj` with block-masked Q8_0 / Q4_0 / F16 / F32 kernels; off by default; `NEXUS_NNS_GATE`. | `engine.rs` `run_dense_mlp_block`, `nexus-ternary-kernels/src/block_sparse.rs`, `neuro_gate.rs` | none | Exact when every block is kept; perplexity and time table on Qwen2.5 0.5B, archived. | **done, negative result** 2026-11-30: block gating costs too much quality (section 7.1); kept as an opt-in tool |
| `NNS-1b` | Element-level gate with real speed: input-major Q8_0 copies of the FFN projections (block-major layout, built on first use) and a kernel that reads only the weights of non-zero inputs. Modes `sdown=<f>` (down projection) and `sffn=<f>` (gate, up and down). | `neuro_gate.rs` (`InputMajorQ8`, `sparsify_top`), `block_sparse.rs` (`axpy_q8_0_block_major`), `engine.rs` (`linear_input_major`) | `NNS-0` | Perplexity within 1 % of gate off at 50 % sparsity with a measured ms/token gain, archived. | **done (negative)** 2026-12-07: projections 1.6x to 1.9x faster at 50 % and whole token 8 to 15 % faster on Phi-4-mini on 2026-11-30, but perplexity +7 to +15 % (section 7.2); since the new dense kernels, `sffn=0.75` is about 2x slower than dense decode (section 7.22), so the target cannot be met with these kernels; PC re-check in 7.20 item 6 |
| `NNS-1c` | Per-layer calibrated keep fractions: a calibration pass picks, per layer, the smallest keep whose dropped part changes the projection output by at most `eps` (90th percentile over tokens); a validated JSON profile (`GateProfile`) and `profile` gate mode apply them. Attention projections not yet. | `neuro_gate.rs` (`GateProfile`, `needed_keep`), `engine.rs` (`calibrate_gate`, `set_gate_profile`, `needed_keep_output`) | `NNS-1b` | 1 % perplexity target met with a speed gain, archived. | **done, negative result** 2026-12-01: no better than one level for all layers at equal sparsity on Qwen2.5 0.5B or Phi-4-mini (section 7.3) |
| `NNS-1d` | Sparsity-aware recovery: a short LoRA fine-tune (native trainer, `NRT-9`) with the gate on, so the model learns to work with sparse activations; published work recovers most of the loss this way. Then re-measure `sdown` / `sffn`. | `lora_train.rs` with the gate active, `neuro_gate.rs` | `NNS-1b`, `NRT-9` | Perplexity within 2 % of the base at 50 % with the measured speed gain, archived. | **done (negative)** 2026-12-07: trainer support done; recovers 19 to 43 % of the gap on Qwen2.5 0.5B, target not met (sections 7.6, 7.7); the speed half of the target is gone too, because the sparse paths are now slower than dense (section 7.22) |
| `NNS-1e` | Recovery at scale: distil the dense model over a real corpus (one pass, batched teacher) and track held-out perplexity against training tokens. | `tests/nns_recover.rs` (`real_model_corpus_recovery`) | `NNS-1d` | Same target as `NNS-1d`. | done (2026-12-01, negative: recovery plateaus at a third to a half of the gap, section 7.7) |
| `NNS-2` | Same gate inside MoE experts and the shared expert. | `run_sparse_moe_block` | `NNS-1` | Table on Qwen3-MoE / DeepSeek-V2-Lite. | done (2026-12-01, measured on Granite 4.0 H Tiny instead, section 7.8) |
| `NNS-3` | Adaptive top-k experts (drop weak experts below a router-weight threshold). | `route_experts` | `NNS-2` | Expert reads per token and quality, archived. | done (2026-12-01, section 7.9: modest trade-off, off by default) |
| `NNS-4` | Exact reuse caches: image embeddings by SHA-256, document embeddings by content hash, Whisper skipping non-voiced windows. | `vision_gemma3.rs`, `embed_rerank.rs`, `speech_asr_candle.rs`, `speech_vad.rs` | none | Hit rate and saved time; outputs bit-identical on a hit. | done (2026-12-01, section 7.4) |
| `NNS-5` | Predictor-based neuron skipping for `gate/up_proj` rows (Deja Vu style), predictor trained from `NNS-0` profiles. | `engine.rs`, new `neuro_predictor.rs` | `NNS-1`, `NNS-6` | Better speed than `NNS-1` at equal perplexity, archived. | **done (negative)** 2026-12-07: training-free predictors (section 7.11) and trained predictor `tpred` (section 7.22) built and measured; none beats dense decode; PC re-check listed in 7.20 item 6 |
| `NNS-6` | `.nxn` v1 profile container: writer, fuzzed reader, signature, base-digest check, `nexus-runtime nxn profile` command that measures and writes safe thresholds. | new `crates/nexus-runtime/src/nxn.rs`, `fuzz/` | `NNS-1` | Round trip + fuzz + tampered-file refusal tests; a real profile for Qwen2.5 0.5B. | done (2026-12-01, section 7.5; auto-loading added 2026-12-01 with `NEXUS_NNS_NXN`; cargo-fuzz target `fuzz_nxn` added 2026-12-07) |
| `NNS-7` | Diffusion step cache (DeepCache-style) for the candle U-Net: cache block features between steps, inside the U-Net forward only (region-only recompute moved to `OGEC` per-patch freezing). | `image_diffusion_candle.rs` | `NRT-7` (multi-step schedulers) | Fixed-seed pictures: time saved and a similarity score versus no cache, safety gate on. | **done** 2026-12-01 at whole-U-Net level (section 7.12); inner block-feature caching (DeepCache, `deep=<n>[:<depth>]`) built and measured 2026-12-07, negative versus the whole-step cache (section 7.23) |
| `NNS-8` | `ThalamusMux`: typed packet queue per session, wake-on-packet for every back end, no polling. | `capability_router.rs`, `serving.rs` | `RCR` scheduler and `ControlPlaneMailbox` | Idle CPU and RSS measurements; full-duplex voice test (listen while speaking). | [x] Closed 2026-12-12 (partial-row review): `ThalamusMux` with typed packets and a full-duplex voice test on real models. remaining work: PRC-25 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: partial: mux and duplex test done (section 7.16); route wiring waits for the realtime socket |
| `NNS-9` | Elastic precision: lower-precision copies of cold experts / slices picked by the memory arbiter under pressure. | `memory_arbiter.rs`, `big_model.rs` | `NNS-3`, `RCR` slice descriptor | 671B run on the owner's PC with peak RSS under budget. | [x] Closed 2026-12-12 (partial-row review): 4-bit and 2-bit copies, `.q2a` sidecar, faster 2-bit kernel and opt-in cold start built and measured. remaining work: PRC-26 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: partial: 4-bit and 2-bit (`Q2A`) copies, the `.q2a` sidecar, the faster 2-bit kernel and opt-in cold start built and measured (sections 7.17 to 7.19); the 671B timing on its new `.nexus` file waits for the full PC pass (7.20) |
| `NNS-10` | Fast paths: prompt-lookup drafts in `speculative.rs`, fused hot-layer kernels. | `speculative.rs`, kernels | `RCR` cube folding (self-speculative) | Tokens/s with identical greedy output. | [x] Closed 2026-12-12 (partial-row review): prompt-lookup drafts and early-exit self-speculation exist; fused kernels measured at most 3 % so not built. no remaining work. Earlier status: partial 2026-12-02: prompt-lookup drafts (`AG-01`) and early-exit self-speculation (`RCR-8`) already exist; persistent matvec pool added, 2-6 % faster with identical greedy output (section 7.13); **done** 2026-12-07: a decode profile shows fused hot-layer kernels could save at most about 3 %, so they are not built; the remaining levers are the matvec kernel (`RTM-5` / `RTM-6`) and pool barrier waiting (latency thread) (section 7.24) |
| `NNS-11` | Video and streaming-audio delta reuse (patch-level, chunk-level) with measured tolerance. | `vision_input.rs`, `av.rs`, Mamba state | `NNS-4`, `NRT-5`, `NRT-8` | Quality versus saved compute on a fixed clip. | [x] Closed 2026-12-12 (partial-row review): frame reuse and streaming audio window reuse built and measured; patch-level reuse measured negative. no remaining work. Earlier status: partial 2026-12-02: near-duplicate frame reuse (tolerance per 32 px patch) and exact streaming audio window reuse built and measured (section 7.14); patch-level reuse inside the encoder built and measured 2026-12-07, negative (section 7.21); **done**: frame reuse and audio window reuse stay as the useful parts |
| `NNS-12` | Plasticity research: three-factor Hebbian fast weights as a `.nxu` overlay, compared with LoRA (`NRT-9`). | `lora_overlay.rs`, new `neuro_plasticity.rs` | `NRT-9`, `NNS-6` | Held-out comparison archived; adopted only if it wins. | done: not adopted (section 7.15) |
| `NNS-13` | Desktop: show the gate level, measured speed/quality and the `.nxn` profile in the model settings next to the runtime / proxy choice. | `claude-ui` model settings | `NNS-1`, `NNS-6` | Desktop click-through run. | [x] Closed 2026-12-12 (partial-row review): runtime routes and the Speed tab are built. remaining work: PRC-27 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: runtime routes and Speed tab done (section 7.10); click-through on a real desktop open |

### 7.1 First measurement (2026-11-30, Qwen2.5 0.5B Instruct Q8_0, native, 4 vCPU cloud)

Run: [`2026-11-30_224743Z_runtime_9ca3e3d`](../../HistoryTest/runs/2026-11-30_224743Z_runtime_9ca3e3d/RUN.md).
Teacher-forced over a fixed 199-token passage; "agree" is next-token argmax agreement with the gate off.

| Setting | Skipped | Perplexity | Agree | ms / token |
|---|---|---|---|---|
| off | 0 % | 19.65 | 1.000 | 60.6 |
| block keep 0.9 | 10 % | 21.88 | 0.879 | 56.0 |
| block keep 0.75 | 25 % | 31.64 | 0.779 | 58.8 |
| block keep 0.5 | 50 % | 157.6 | 0.437 | 58.8 |
| block tau 0.1 | 3 % | 19.76 | 0.990 | 58.1 |
| block tau 0.3 | 8 % | 21.33 | 0.884 | 60.3 |
| element keep 0.75 (dense kernel, quality only) | 25 % | 19.82 | 0.970 | 57.9 |
| element keep 0.5 (dense kernel, quality only) | 50 % | 19.69 | 0.879 | 58.1 |
| element keep 0.35 (dense kernel, quality only) | 65 % | 21.87 | 0.854 | 58.1 |

What this shows:
- **Block-structured gating does not work on this SwiGLU model.** The energy profile (gate off) puts most 32-wide
  blocks between 0.3x and 2x of the mean block energy, so there are almost no quiet blocks to skip; dropping a quarter
  of them raises perplexity by 60 %.
- **Element-level sparsity does work:** zeroing the smallest half of the FFN intermediate leaves perplexity unchanged
  (19.65 to 19.69). This matches the published training-free results for SwiGLU models and is far from the spec's
  70 to 92 %: at 65 % perplexity already rises 11 %.
- **No speed-up yet:** time differences are within run-to-run noise (about 5 %). The down projection is about a fifth
  of this model's per-token weight reads (the 151 936-row output layer is larger), and row-major quantised weights cannot
  skip single input columns. `NNS-1b` adds the input-major layout that turns element sparsity into skipped reads.

### 7.2 NNS-1b measurement (2026-11-30, native, 4 vCPU cloud)

Runs: Qwen2.5 0.5B [`2026-11-30_233849Z_runtime_4693c38`](../../HistoryTest/runs/2026-11-30_233849Z_runtime_4693c38/RUN.md),
Phi-4-mini 3.8B (Q4_K_M GGUF compiled to Q8_0) [`2026-11-30_234358Z_runtime_4693c38`](../../HistoryTest/runs/2026-11-30_234358Z_runtime_4693c38/RUN.md).

Projection alone (layer 0, 4 threads, dense row-major kernel versus input-major sparse kernel at 50 % kept):

| Model | `down_proj` | `gate_proj` |
|---|---|---|
| Qwen2.5 0.5B (896 x 4864) | 410 us to 243 us (1.69x) | 418 us to 256 us (1.63x) |
| Phi-4-mini (3072 x 8192) | 1219 us to 638 us (1.91x) | 1429 us to 738 us (1.94x) |

Whole model, Phi-4-mini, teacher-forced over the fixed passage:

| Setting | Perplexity | Agree | ms / token |
|---|---|---|---|
| off | 13.79 | 1.000 | 333.5 |
| `ekeep=0.5` (quality only) | 14.56 | 0.889 | 333.1 |
| `sdown=0.5` | 14.75 | 0.889 | 306.5 (8 % faster) |
| `sdown=0.4` | 15.73 | 0.794 | 308.4 |
| `sffn=0.75` | 14.80 | 0.910 | 301.6 (10 % faster) |
| `sffn=0.6` | 15.89 | 0.774 | 282.8 (15 % faster) |

On Qwen2.5 0.5B `sdown=0.5` gives perplexity 20.09 against 19.65; whole-token times there were within run-to-run
noise (the 151 936-row output layer and attention dominate a model that small).

What this shows: the kernel does what it should (close to 2x on the projections it touches), and the speed carries
through to whole tokens on a 3.8B model. But one keep fraction for every layer costs 7 to 15 % perplexity on
Phi-4-mini, more than on Qwen 0.5B, so it is not yet a setting to turn on by default. Published work gets its quality
from per-layer thresholds calibrated on data; that is `NNS-1c`. The copies cost RAM: about 1.06 bytes per FFN weight
for each projection gated (on Phi-4-mini, `sffn` adds about 2.6 GB).

### 7.3 NNS-1c measurement (2026-12-01, native, 4 vCPU cloud)

Runs: Qwen2.5 0.5B [`2026-12-01_002651Z_runtime_81f05db`](../../HistoryTest/runs/2026-12-01_002651Z_runtime_81f05db/RUN.md),
Phi-4-mini [`2026-12-01_002930Z_runtime_81f05db`](../../HistoryTest/runs/2026-12-01_002930Z_runtime_81f05db/RUN.md).
Calibrated on a separate 170-token text, measured on the same passage as before.

| Model | Setting | Mean keep (input / intermediate) | Perplexity | Compare: one level for all layers |
|---|---|---|---|---|
| Qwen2.5 0.5B | off | 1 / 1 | 19.65 | |
| Qwen2.5 0.5B | profile eps 0.1 | 0.65 / 0.62 | 23.02 | `sffn=0.6`: 22.75 |
| Qwen2.5 0.5B | profile eps 0.2 | 0.43 / 0.45 | 39.75 | `sffn=0.5`: 29.50 |
| Phi-4-mini | off | 1 / 1 | 13.79 | |
| Phi-4-mini | profile eps 0.05 | 0.82 / 0.72 | 14.83 | `sffn=0.75`: 14.80 |
| Phi-4-mini | profile eps 0.1 | 0.70 / 0.57 | 16.82 | `sffn=0.6`: 15.89 |

An earlier criterion (keep a share of each vector's energy) did no better on Qwen2.5 0.5B (eps 0.02: perplexity
21.96 at 0.66 / 0.53). Conclusion: on these models the quality loss of training-free activation sparsity is not
caused by giving every layer the same level, so per-layer calibration does not recover it. The remaining options are
training the model to tolerate sparsity (`NNS-1d`) or accepting the trade-off. Given that, the next task is `NNS-4`
(exact reuse caches), which has no quality cost.

### Security rules for all NNSR work

- `NNS-SR-1` Every gate and cache is off by default and can be turned off per request; turning it on never changes
  safety gates (content gate, tool allowlist, media safeguards stay on the full path).
- `NNS-SR-2` Configuration values (thresholds, keep fractions, cache sizes) are range-checked; out-of-range values are
  refused with a named error, not clamped silently (CWE-20). An invalid environment value leaves the feature off and
  prints one warning, so a typo never changes model output.
- `NNS-SR-3` `.nxn` files are untrusted input: size and count caps, section bounds checked before reads, digest and
  signature verified before use, unknown kinds refused (CWE-125, CWE-190, CWE-345, CWE-400, CWE-502 n/a: data only).
- `NNS-SR-4` Caches keyed by content hash use SHA-256 and are per user / per session where outputs could leak between
  sessions (CWE-200); cache sizes are bounded (CWE-400).
- `NNS-SR-5` Plasticity overlays are signed `.nxu` files and pass the same verifier as any update before they load.

---

### 7.4 `NNS-4` exact reuse caches

Run [`2026-12-01_014714Z_runtime_70135ed`](../../HistoryTest/runs/2026-12-01_014714Z_runtime_70135ed/RUN.md), cloud CPU.
Every hit was bit-identical to the fresh result.

| Input | First run | Repeat | Notes |
|---|---|---|---|
| Gemma 3 4B picture (640x480, 256 soft tokens) | 59.5 s | 1.3 ms | One changed pixel: 55.6 s (a different picture, no false hit). |
| Qwen3-Embedding 0.6B, 8 passages | 2374 ms | 0.011 ms | Text cache cleared on gate / adapter change (tested). |
| Whisper tiny, 4 windows (speech, silence, speech, faint noise), `NEXUS_ASR_SKIP_SILENT=1` | 4.3 s | 3.1 s | 2 windows skipped; speech text unchanged; the stray "you" Whisper wrote for each silent window is gone. |

The caches have no quality cost but a timing side channel on shared servers, so by `NNS-SR-1` they are off by default
(`NEXUS_NNS_REUSE=on` turns them on; corrected 2026-12-01 after PR #378 first shipped them on). Skipping silent
windows changes the text, so it is opt-in too. Feature page:
[`neuro-synaptic-reuse-cache.md`](../features/neuro-synaptic-reuse-cache.md).

### 7.5 `NNS-6` `.nxn` profiles

`nexus-runtime nxn profile` on Qwen2.5 0.5B Q8_0 ([`2026-12-01_022832Z_runtime_12d05b9`](../../HistoryTest/runs/2026-12-01_022832Z_runtime_12d05b9/RUN.md)): perplexity off 16.73;
`sffn` 0.9: 16.88, 0.8: 16.48, 0.75: 17.05, 0.7: 16.97, 0.6: 18.60, 0.5: 21.14; calibrated profile 16.72. Suggested
`sffn=0.7` (+1.5 %), stored in a 736-byte signed file. Tampered, wrong-model and untrusted-key files were refused. The
default evaluation passage is short, so these perplexities are noisy (0.8 below off); a longer `--eval-text` is
better for a real suggestion. Signing uses the `.nxu` update key (Ed25519) rather than the P-256 scheme proposed in
section 5, so one key covers both runtime-written formats. Format: [`nxn-format.md`](../files/nxn-format.md).

### 7.6 `NNS-1d` sparsity-aware recovery (2026-12-01, Qwen2.5 0.5B Instruct Q8_0, 4 vCPU cloud)

The native LoRA trainer can now run the FFN with the same top-k mask as the `sffn` gate
(`LoraTrainer::set_ffn_sparsity`; trainer and engine agree to 8 % of the sparsity effect on the synthetic model) and
can distil a teacher's top-k next-token distribution (`LoraTrainer::step_distill`). The test
`tests/nns_recover.rs` has the dense model write 32 continuations of 96 tokens (3,260 tokens), trains a rank-8 adapter
with `sffn=0.5` on, and measures perplexity on two held-out passages.

| Run | Loss, steps, lr | Passage 1 | Passage 2 | Share of the gap recovered |
|---|---|---|---|---|
| dense (no gate) | | 19.65 | 28.90 | |
| `sffn=0.5`, no adapter | | 29.50 | 39.48 | 0 % |
| [1](../../HistoryTest/runs/2026-12-01_034049Z_runtime-nns-recover-real_80ca98d/RUN.md) | cross-entropy on sampled tokens, 300, 2e-4 | 125.6 | 203.4 | worse (memorised, loss 0.11) |
| [2](../../HistoryTest/runs/2026-12-01_034049Z_runtime-nns-recover-real_80ca98d-2/RUN.md) | top-64 distillation, 64, 1e-4 | 26.74 | 38.42 | 28 % / 10 % |
| [3](../../HistoryTest/runs/2026-12-01_034049Z_runtime-nns-recover-real_80ca98d-3/RUN.md) | top-64 distillation, 192, 2e-4 | 25.29 | 37.47 | 43 % / 19 % |

Top-1 agreement with the dense model rose from 69.6 % to 77.8 % (run 3). Removing the adapter restores the dense
numbers exactly. Conclusion: distillation works in the right direction and scales with training, but 3,260
self-written tokens is far below what published sparsity recovery uses, and the target (within 2 % of dense) is not
met. Generating the teacher text one token at a time costs about 75 ms per token on this machine, so the next step
(`NNS-1e`, section 7.7) is a larger run: a few hundred thousand tokens of teacher text from batched prefill over a
licensed text corpus, on the owner's PC per the long-runs rule. Until then `sffn` stays an opt-in quality-for-speed
trade-off, and the suggested `.nxn` levels (0.7 to 0.75, about +1.5 % perplexity) remain the practical setting.

### 7.7 `NNS-1e` recovery on a real corpus (2026-12-01, Qwen2.5 0.5B Q8_0, `sffn=0.5`, 4 vCPU cloud)

Run [`2026-12-01_061444Z_runtime-nns-recover-real_57c1a4d`](../../HistoryTest/runs/2026-12-01_061444Z_runtime-nns-recover-real_57c1a4d/RUN.md). Teacher: the dense model's top-64 over 128-token windows of WikiText-2 (CC BY-SA 4.0,
used for training only, not committed), one batched pass per window; one pass over the data, rank-8 adapter, lr 2e-4.
Held out: the two passages of section 7.6 and the last 1,024 corpus tokens in two halves. The run stopped at the
session's 2-hour limit after the third checkpoint.

| Setting | Passage 1 | Passage 2 | Corpus tail a | Corpus tail b |
|---|---|---|---|---|
| dense | 19.65 | 28.90 | 23.29 | 43.58 |
| `sffn=0.5` | 29.50 | 39.48 | 38.86 | 80.88 |
| + adapter after 37.5k tokens | 28.68 | 40.94 | 37.00 | 74.48 |
| + adapter after 75k tokens | 23.54 | 34.96 | 36.38 | 69.93 |
| + adapter after 112.5k tokens | 25.60 | 36.51 | 39.12 | 68.74 |

Recovery peaks at 16 to 61 % of the gap and does not keep growing with more data; with the adapter on the dense
model the corpus tails get worse (26.07 / 48.77 at 75k), so the adapter is not a general improvement either.
Conclusion: a small LoRA cannot teach Qwen2.5 0.5B to tolerate 50 % FFN sparsity; that would need full fine-tuning
of the FFN weights (out of scope for a profile-only `.nxn`, NNS-D1). `NNS-1` work stops here; the practical setting
stays the `.nxn` suggestion (about `sffn=0.7`, +1.5 % perplexity, section 7.5).

### 7.8 `NNS-2` gate inside MoE experts (2026-12-01, Granite 4.0 H Tiny Q8_0, 4 vCPU cloud)

`sffn` / `sdown` (and a profile's per-layer keeps) now reach every routed expert and the shared expert; the sparsified
input is computed once per layer and shared by the experts. The sparse weight copies of all projections together are
capped at 6 GiB (`MAX_INPUT_MAJOR_CACHE_BYTES`); past the cap a projection runs the dense kernel on the same sparsified
input. Granite 4.0 H Tiny (7B, 64 experts plus a shared expert, Mamba-2 hybrid) stands in for Qwen3-MoE /
DeepSeek-V2-Lite, which do not fit this machine's 15 GB at Q8_0. Run [`2026-12-01_062424Z_runtime-nns-moe-real_57c1a4d`](../../HistoryTest/runs/2026-12-01_062424Z_runtime-nns-moe-real_57c1a4d/RUN.md), 199-token passage.

| Setting | Perplexity | ms / token | Sparse copies |
|---|---|---|---|
| off | 10.79 | 302 | 0 |
| `sffn=0.75` | 10.68 | 293 | 5.0 GiB |
| `sffn=0.6` | 11.49 | 277 | 5.1 GiB |
| `sffn=0.5` | 11.30 | 291 | 5.1 GiB |
| `sdown=0.5` | 11.02 | 305 | 5.1 GiB |

Quality holds better than on the dense models (+2 to +6 % at keep 0.5 to 0.6), but speed hardly changes (0 to 8 %,
one pass each) and the copies cost about 5 GiB of RAM: the experts are small and this hybrid spends most of its time
outside the FFNs. Verdict: supported, off by default, not worth turning on for this model; `NNS-3` (adaptive top-k
experts) targets expert reads directly and is the better next lever for MoE.

### 7.9 `NNS-3` adaptive expert count (2026-12-01, Granite 4.0 H Tiny Q8_0)

`NEXUS_NNS_EXPERTS=mass=<f>` (or `NexusEngine::set_expert_mass`) keeps the strongest routed experts of each token until
they hold `f` of the selected router weight, at least one; the skipped experts' contributions are dropped, the rest
are not renormalised. Off by default; `mass=1` is bit-identical to off. Run [`2026-12-01_065134Z_runtime-nns-moe-real_3f9161d`](../../HistoryTest/runs/2026-12-01_065134Z_runtime-nns-moe-real_3f9161d/RUN.md), same passage as 7.8.

| Expert mass | Perplexity | ms / token | Experts run (of 64) |
|---|---|---|---|
| off (top-6) | 10.79 | 307 | 9.4 % |
| 0.95 | 10.78 | 327 | 9.3 % |
| 0.9 | 11.23 | 333 | 8.5 % |
| 0.8 | 11.42 | 291 | 7.0 % |
| 0.7 | 12.06 | 275 | 5.7 % |

Skipping a quarter of the experts costs +5.8 % perplexity; 0.7 skips 39 % of them for +11.7 % and about 10 % speed.
Single-pass times vary by 5 to 10 %, so only the 0.7 gain is clearly above noise. The expert FFNs are a small share
of this hybrid's time; models whose time is dominated by experts (Qwen3-30B-A3B, DeepSeek) should gain more and are
the next measurement when a machine with enough RAM is available (the owner's PC).

Owner's PC (Ryzen 9 5900X, 96 GiB; GGUF loaded directly; same passage), runs [`2026-12-01_065300Z_runtime-nns-moe-pc_be95632`](../../HistoryTest/runs/2026-12-01_065300Z_runtime-nns-moe-pc_be95632/RUN.md) and
[`2026-12-01_074500Z_runtime-nns-moe-pc_be95632`](../../HistoryTest/runs/2026-12-01_074500Z_runtime-nns-moe-pc_be95632/RUN.md):

| Model | Setting | Perplexity | ms / token | Experts run |
|---|---|---|---|---|
| Qwen3-Coder-30B-A3B (top-8 of 128) | off | 13.33 | 1247 | 6.25 % |
| | mass 0.9 | 12.52 | 1052 | 5.4 % |
| | mass 0.8 | 12.95 | 747 | 4.5 % |
| | mass 0.7 | 14.48 | 592 | 3.7 % |
| | `sdown=0.5` | 13.11 | 979 | 6.25 % |
| | `sffn=0.5` | 13.50 | 1242 | 6.25 % |
| gpt-oss-20b (top-4 of 32) | off | 12.40 | 363 | 12.5 % |
| | mass 0.8 | 13.23 | 334 | 10.1 % |
| | mass 0.7 | 13.18 | 345 | 9.1 % |
| | `sffn=0.5` | 14.27 | 389 | 12.5 % |

On the expert-heavy Qwen3-30B, `mass=0.8` runs 40 % faster with no measurable quality loss on this passage
(12.95 against 13.33; one 199-token passage, so differences under about 5 % are noise) and `mass=0.7` runs 53 %
faster for +8.6 %. That makes `mass=0.8` the first Neuro-Synaptic setting with a large real speed-up at no visible
cost; it is still off by default until it is measured on longer text. gpt-oss-20b routes few, evenly weighted experts,
so mass skips little. On both models the sparse expert copies hit the 6 GiB cap, so `sffn` mostly ran the dense
kernel and gave no speed-up; `sdown=0.5` was 22 % faster on Qwen3-30B. Follow-ups: copies only for the experts a
token stream actually uses, and a longer evaluation text. Two other local MoE models (Qwen3-Next, Qwen3.6-35B-A3B)
were refused because the native runtime has no Gated DeltaNet layers yet.

Longer text (1,024 tokens of the WikiText-2 test split, fetched by
[`scripts/real/fetch_wikitext_eval.py`](../commands/fetch-wikitext-eval.md)). Granite 4.0 H Tiny, 4 vCPU cloud, run
[`2026-12-01_085153Z_runtime-nns-moe-real_babcc61`](../../HistoryTest/runs/2026-12-01_085153Z_runtime-nns-moe-real_babcc61/RUN.md):

| Expert mass | Perplexity | ms / token | Experts run (of 64) |
|---|---|---|---|
| off | 7.138 | 304 | 9.4 % |
| 0.95 | 7.159 (+0.3 %) | 304 | 9.2 % |
| 0.9 | 7.164 (+0.4 %) | 290 (-5 %) | 8.2 % |
| 0.8 | 7.325 (+2.6 %) | 267 (-12 %) | 6.7 % |
| 0.7 | 7.305 (+2.3 %) | 258 (-15 %) | 5.4 % |

On the longer text the cost of `mass=0.8` drops from +5.8 % to +2.6 % on Granite. The same run on Qwen3-Coder-30B on
the owner's PC measured only the baseline (perplexity 6.893, 1,257 ms/token) before Windows ran out of commit memory
(a background process held about 81 GB), run
[`2026-12-01_101500Z_runtime-nns-moe-pc_babcc61`](../../HistoryTest/runs/2026-12-01_101500Z_runtime-nns-moe-pc_babcc61/RUN.md)
(partial). The re-run with memory free completed, run
[`2026-12-01_112700Z_runtime-nns-moe-pc_babcc61`](../../HistoryTest/runs/2026-12-01_112700Z_runtime-nns-moe-pc_babcc61/RUN.md):

| Qwen3-Coder-30B-A3B, 1,024 tokens | Perplexity | ms / token | Experts run |
|---|---|---|---|
| off | 6.893 | 1441 | 6.25 % |
| mass 0.95 | 6.872 | 1321 | 6.1 % |
| mass 0.9 | 6.870 | 1037 | 5.4 % |
| mass 0.8 | 6.877 | 1219 | 4.5 % |
| mass 0.7 | 6.911 (+0.3 %) | 610 | 3.6 % |

On the longer text no expert mass down to 0.7 moves perplexity by more than 0.3 %, while 0.7 runs 42 % fewer experts
and was 2.4x faster. The timings are noisy (another build was running on the PC; 0.8 timed slower than 0.9), so the
speed column is indicative only; the expert counts are exact. Recommendation for large expert-heavy MoE models:
`mass=0.8` as the safe choice and `mass=0.7` when speed matters, both still opt-in (`NNS-SR-1`).

### 7.10 `NNS-13` desktop settings (2026-12-01)

The runtime has two routes: `GET /v1/nexus/neuro` lists every loaded model's gate setting, expert mass, whether it is
an MoE model, the installed `.nxn` profile summary and the bytes held by sparse weight copies; `POST
/v1/nexus/neuro/set` (management token) changes one loaded model's gate and / or expert mass. Bad values are refused
before anything changes, and the internal `calibrate` mode cannot be set. Changes last until the runtime restarts.
The desktop shows them in Runtime → Speed (`claude-ui/src/views/RuntimeNeuro.tsx`); applying is a sensitive action
with a native confirmation in the Rust shell. The routes are not part of the P2P-AI profile allow-list. Tests:
[`2026-12-01_090935Z_runtime-nns_babcc61`](../../HistoryTest/runs/2026-12-01_090935Z_runtime-nns_babcc61/RUN.md),
[`2026-12-01_090935Z_claude-ui_babcc61`](../../HistoryTest/runs/2026-12-01_090935Z_claude-ui_babcc61/RUN.md).
Open: a click-through on a real desktop build with a loaded model.

### 7.11 `NNS-5` predicted neurons (2026-12-01, 4 vCPU cloud, built-in passage)

Two training-free ways to choose which FFN neurons run for each token, both off by default:

- `lpred=<keep>`: a rank-64 copy of `gate_proj` and `up_proj` (seeded randomised range finder with one power
  iteration, `neuro_predictor.rs`) predicts `|act(gate) * up|`; only the top neurons' rows of `gate_proj` / `up_proj`
  and columns of `down_proj` run.
- `pred=<keep>` (gate-guided, as in CATS 2024): `gate_proj` runs in full and `|act(gate)|` ranks the neurons; only the
  top neurons' rows of `up_proj` and columns of `down_proj` (input-major copy) run.

| Model | Setting | Perplexity | ms / token |
|---|---|---|---|
| Qwen2.5 0.5B | off | 19.65 | 82 |
| | `sffn=0.75` | 20.11 | 68 |
| | `pred=0.75` | 20.24 | 71 |
| | `pred=0.5` | 39.96 | 68 |
| | `lpred=0.9` | 30.63 | 109 |
| | `lpred=0.75` | 79.72 | 97 |
| Phi-4-mini 3.8B | off | 13.79 | 519 |
| | `sffn=0.75` | 14.80 (+7.3 %) | 464 (-10.5 %) |
| | `pred=0.75` | 14.37 (+4.2 %) | 475 (-8.5 %) |
| | `sffn=0.6` | 15.89 | 410 |
| | `pred=0.6` | 16.07 | 445 |

The low-rank predictor ranks neurons badly (a rank-64 copy keeps too little of each layer) and costs more than it
saves: a negative result, kept as `lpred` for comparison. The gate-guided `pred=0.75` keeps more quality than
`sffn=0.75` on Phi-4-mini for a little less speed, and is no better on Qwen2.5 0.5B. Neither reaches the plan's bar
(better speed than `NNS-1` at equal perplexity). The open part of `NNS-5` is a predictor trained on activations
(Deja Vu), which needs a calibration corpus pass per model and would be stored in `.nxn` section 3. Runs:
[`2026-12-01_101411Z_runtime-nns-pred-real_c494395`](../../HistoryTest/runs/2026-12-01_101411Z_runtime-nns-pred-real_c494395/RUN.md) (low-rank; its rows are labelled `pred` because the mode was renamed `lpred` before commit),
[`2026-12-01_101412Z_runtime-nns-pred-real_c494395`](../../HistoryTest/runs/2026-12-01_101412Z_runtime-nns-pred-real_c494395/RUN.md),
[`2026-12-01_101412Z_runtime-nns-pred-real_c494395-2`](../../HistoryTest/runs/2026-12-01_101412Z_runtime-nns-pred-real_c494395-2/RUN.md).

### 7.12 `NNS-7` diffusion step cache (2026-12-01, SD 2.1-base, 512 x 512, 20 DDIM steps, guidance 7.5, 4 vCPU cloud)

A skipped step reuses the previous step's guided noise prediction instead of running the U-Net (twice, with guidance).
Warm-up steps 0-1 and the last step always run. `NEXUS_NNS_STEP_CACHE`, off by default
([feature page](../features/neuro-synaptic-step-cache.md)). Mean over three fixed prompts; off took about 435 s per
picture; PSNR and mean absolute difference (0-255) are against the off picture.

| Setting | U-Net steps skipped | Speed-up | PSNR (min) | Mean abs. diff. |
|---|---|---|---|---|
| `every=2` | 8 / 20 | 1.56x | 24.6 dB (16.9) | 12.2 |
| `every=3` | 11 | 2.00x | 23.0 dB (17.6) | 13.6 |
| `adaptive=0.1` | 10.7 | 1.95x | 25.7 dB (19.2) | 10.8 |
| `adaptive=0.2` | 12.3 | 2.28x | 22.6 dB (16.5) | 15.7 |
| `adaptive=0.3` | 13 | 2.45x | 21.0 dB (15.9) | 18.0 |

Every setting kept the layout and subject of each picture. `adaptive=0.1` is the recommended setting: as fast as
`every=3` and the closest pictures. By eye, `adaptive=0.3` added a faint red ghost behind the apple and `adaptive=0.2`
and `0.3` added a small table to the reading room. Low PSNR on the reading-room prompt (about 17-19 dB for all
settings) comes from many fine book spines shifting slightly, not from a changed scene. The equality check (off gives
exactly the pixels of `generate`) passed. Run:
[`2026-12-01_165246Z_runtime-nns-stepcache-real_9cc7e11`](../../HistoryTest/runs/2026-12-01_165246Z_runtime-nns-stepcache-real_9cc7e11/RUN.md).
Open: caching inner U-Net block features (DeepCache proper), which would keep more detail per saved second.

### 7.13 `NNS-10` persistent matvec pool (2026-12-02, 4 vCPU cloud)

The two speculative fast paths named in `NNS-10` were already built by other plans: prompt-lookup drafting
(`AG-01`, `NEXUS_SPECULATIVE=prompt-lookup`) and early-exit self-speculation (`RCR-8`). The remaining cost looked at
here: every row-sharded matvec started its own threads with `std::thread::scope`, about 90 microseconds for four
threads on this machine, and a small model runs over a hundred of them per token. `matvec_pool.rs` keeps one
process-wide worker pool (rayon 1.12.0, already compiled in through candle, so no new crate) sized to
`NEXUS_MATVEC_THREADS`. The single, batched, gated (`sdown`/`sffn`) and predicted-row matvecs run their shards on
it; shards and kernels are unchanged, so outputs are bit-identical. On by default because it changes no numbers;
`NEXUS_MATVEC_POOL=0` restores the old path.

Median of three runs each, greedy, same prompt, pool against scoped threads:

| Model | Setting | Pool ms / token | Scoped ms / token | Change | Greedy output |
|---|---|---|---|---|---|
| Qwen2.5 0.5B Q8_0 | dense | 62.4 | 63.9 | -2.2 % | identical |
| Qwen2.5 0.5B Q8_0 | `sffn=0.75` | 51.9 | 55.2 | -6.0 % | identical |
| Phi-4-mini Q8_0 | dense | 403.3 | 416.6 | -3.2 % | identical |

A small, consistent gain, near the noise of a shared cloud CPU; prefill time did not change. Runs:
[`2026-12-02_010959Z_runtime-nns-pool-real_d71fe0e`](../../HistoryTest/runs/2026-12-02_010959Z_runtime-nns-pool-real_d71fe0e/RUN.md) (final),
[`2026-12-02_011000Z_runtime-nns-pool-real_d71fe0e`](../../HistoryTest/runs/2026-12-02_011000Z_runtime-nns-pool-real_d71fe0e/RUN.md) (first trial, single matvec path only: -5.5 % / -4.3 %),
full suite 1,117 passed [`2026-12-02_011000Z_runtime-nns_d71fe0e`](../../HistoryTest/runs/2026-12-02_011000Z_runtime-nns_d71fe0e/RUN.md).
Not moved to the pool: the MoE expert dispatch (work-stealing per expert), MLA attention heads and the page-in
prefetch readers. Open: fused hot-layer kernels (for example gate and up projections in one pass).

### 7.14 `NNS-11` video and streaming-audio delta reuse (2026-12-02, 4 vCPU cloud)

Unblocked by `NRT-5` (SmolVLM, Qwen2-VL) and `NRT-8` (Voxtral). Both parts are off by default.

**Video: near-duplicate frames** (`neuro_frame_reuse.rs`, `NEXUS_NNS_FRAME_REUSE=<tolerance>`, 0.5 to 32). A
picture of the same size as one of the last four encoded frames reuses that frame's soft tokens when every
32 x 32 pixel patch differs by less than the tolerance (mean absolute difference, 0-255). Checking every patch,
not the whole-picture mean, keeps a small moving object from being missed. Clip: Big Buck Bunny 10 s (constant
camera and character motion, a hard case).

| Model, sampling | Tolerance | Frames reused | Speed-up | Token cosine (min) | Captions unchanged |
|---|---|---|---|---|---|
| SmolVLM-256M, 2 frames/s | 2, 4, 8 | 0 / 20 | - | - | 20 / 20 |
| SmolVLM-256M, 10 frames/s | 8 | 0 / 100 | - | - | 100 / 100 |
| | 16 | 30 / 100 | 1.36x | 0.960 | 83 / 100 |
| | 32 | 82 / 100 | 5.50x | 0.940 | 35 / 100 |
| Qwen2-VL 2B, 2 frames/s | 16 | 0 / 20 | - | - | 20 / 20 |
| | 24 | 2 / 20 | 1.08x | 0.64 | 18 / 20 |
| | 32 | 7 / 20 | 1.47x | 0.58 | 14 / 20 |

At 2 frames per second this clip changes too much between frames for any safe reuse. At 10 frames per second,
tolerance 16 skips 30 % of encodes; the changed captions differ in word order or one noun. Tolerance 32 is too
loose. Qwen2-VL's tokens are per patch, so a reused frame's tokens line up worse (cosine about 0.6), though most
captions stay close. A static-camera clip (lecture, screen recording, surveillance) should reuse far more; not yet
measured. Runs: [`2026-12-02_031536Z_runtime-nns-frames-real_9092b04`](../../HistoryTest/runs/2026-12-02_031536Z_runtime-nns-frames-real_9092b04/RUN.md), [`2026-12-02_031536Z_runtime-nns-frames-real_9092b04-2`](../../HistoryTest/runs/2026-12-02_031536Z_runtime-nns-frames-real_9092b04-2/RUN.md).

**Streaming audio: exact windows.** Voxtral encodes each 30 s window on its own. With `NEXUS_NNS_REUSE=on`, a
window whose log-mel values are bit-identical to an earlier one reuses its tokens (SHA-256 key over the values, so
it is exact even though the mel normalisation is clip-wide). A client re-sending a growing 103.5 s stream every
10 s (11 prefixes, 26 windows): 354.5 s without reuse, 181.9 s with it (1.95x), 12 windows reused, tokens
identical. Run: [`2026-12-02_031536Z_runtime-nns-audio-real_9092b04`](../../HistoryTest/runs/2026-12-02_031536Z_runtime-nns-audio-real_9092b04/RUN.md). If louder audio arrives later in a clip, the
normalisation moves every window and nothing is reused; that is correct, not a loss.

Full suite: 1,151 passed, 1 known timing-dependent MPI test failed once (passes alone 4 of 5) [`2026-12-02_032129Z_runtime-nns_9092b04`](../../HistoryTest/runs/2026-12-02_032129Z_runtime-nns_9092b04/RUN.md).
Open: patch-level reuse inside the encoder (recompute only changed patches; the global attention of SigLIP-style
towers makes it approximate) and a static-camera clip.

### 7.15 `NNS-12` Hebbian fast weights versus LoRA (2026-12-02, 4 vCPU cloud)

**Question.** Can a one-pass, local "three-factor" write teach a model new facts as well as LoRA training, and
without damaging what it already knows? The plan adopts it only if it wins.

**The write** (`LoraTrainer::hebbian_write`, research only, not wired into any server path). One forward pass over
a fact; at each answer position of the last N layers it adds `eta/N * m * u k^T / (|u| |k|^2)` to that layer's
`down_proj`, where `k` is the `down_proj` input (centred on the mean over a reference set and kept to its top 5 %
entries by size), `u` is the target token's output-head row times the final-norm gain, and the modulator
`m = 1 - p(target)` makes known tokens write nothing. The deltas live beside the frozen base (`clear_fast_weights`
restores it bit for bit, tested) and are capped at 512 MiB (`MAX_FAST_WEIGHT_BYTES`).

**Experiment** (`tests/nns_plasticity_real.rs`, Qwen2.5 0.5B Q8). Six invented facts ("What is the capital of
Zorvania?" - Quellmar, ...). Scored: recall from the training question, recall from a held-out paraphrase, and six
unrelated general questions (answer loss, and whether greedy answers stay right). LoRA (rank 8, 40 AdamW steps)
trains on the facts plus six replay questions.

| Method | Recall | Paraphrase | Unrelated loss (base 3.75) | Unrelated right (base 5/6) | Time |
|---|---|---|---|---|---|
| Hebbian, eta 8 | 2 / 6 | 0 / 6 | 4.57 | 1 / 6 | 3.2 s |
| Hebbian, eta 16 | 1 / 6 | 1 / 6 | 7.03 | 1 / 6 | 3.1 s |
| Hebbian, eta 32 | 4 / 6 | 1 / 6 | 11.24 | 0 / 6 | 3.3 s |
| LoRA, lr 5e-3 | 0 / 6 | 0 / 6 | 7.10 | 0 / 6 | 574 s (diverged) |
| LoRA, lr 1e-3 | **6 / 6** | **6 / 6** | 2.92 | 0 / 6 | 585 s |

**Verdict: not adopted.** LoRA learns every fact and every paraphrase; the best Hebbian write learns 4 of 6 and
generalises to 1 paraphrase, while breaking general answers far more (loss 11.2). Centring and sparse keys reduced
the damage at a given strength (eta 16: loss 7.0 against 6.5 dense with fewer facts) but did not stop it: in a small
model the last `down_proj` inputs of different questions overlap too much, so a write meant for one question fires
on all of them. The write is about 180 times faster than LoRA, which is its only advantage. Neither method keeps the
unrelated answers right with this little data: LoRA answers "What is the capital of France?" with "Quellmar"; its
lower unrelated loss only reflects the short "X." answer style it learned. So for both, damage must be measured by
greedy answers, not loss alone.

Runs: [`2026-12-02_033630Z_runtime-nns-plasticity-real_a4a154f`](../../HistoryTest/runs/2026-12-02_033630Z_runtime-nns-plasticity-real_a4a154f/RUN.md) (dense, weak), [`2026-12-02_034400Z_runtime-nns-plasticity-real_a4a154f`](../../HistoryTest/runs/2026-12-02_034400Z_runtime-nns-plasticity-real_a4a154f/RUN.md) (dense, strong),
[`2026-12-02_035940Z_runtime-nns-plasticity-real_a4a154f`](../../HistoryTest/runs/2026-12-02_035940Z_runtime-nns-plasticity-real_a4a154f/RUN.md) (centred and sparse), [`2026-12-02_041630Z_runtime-nns-plasticity-real_a4a154f`](../../HistoryTest/runs/2026-12-02_041630Z_runtime-nns-plasticity-real_a4a154f/RUN.md) (LoRA lr 1e-3); unit tests
[`2026-12-02_044000Z_runtime-nns_a4a154f`](../../HistoryTest/runs/2026-12-02_044000Z_runtime-nns_a4a154f/RUN.md) (16 passed). Open, if revisited: key addressing that separates prompts (an
attention-keyed memory instead of `down_proj`), a larger model, and more replay rows for LoRA.

### 7.16 `NNS-8` ThalamusMux (2026-12-02, 4 vCPU cloud)

`neuro_thalamus.rs`: one intake per session for typed packets (text, image, audio, video, tool, control). Each back
end attaches as a receptor for its kinds and gets a worker thread blocked in a bounded channel until a packet
arrives; a control interrupt raises the session's flag at once. Feature page:
[`neuro-synaptic-thalamus.md`](../features/neuro-synaptic-thalamus.md).

**Idle cost.** The text server already sleeps when idle: with Qwen2.5 0.5B loaded, `serve` used 0 CPU ticks over
30 s (11 threads) and, with `--max-sessions 4` batching, 0 ticks over 120 s; RSS 743 MiB
([`2026-12-02_044930Z_runtime-nns-idle_7e2eed8`](../../HistoryTest/runs/2026-12-02_044930Z_runtime-nns-idle_7e2eed8/RUN.md)). Idle mux receptors also measure 0 ticks (unit test and the duplex run).
So the gain of `NNS-8` is not idle CPU on text serving; it is a place where several live back ends of one session
can run together and be interrupted.

**Full duplex** (`tests/nns_duplex_voice_real.rs`, all native: Parler-TTS tiny speaks, streaming VAD plus Whisper
tiny listen, JFK clip as 100 ms packets at real-time pace while the speech is being generated):

| Measure | No lead silence | 3 s silence first |
|---|---|---|
| Audio packet wait for the ears (p50 / p99 / max) while the TTS runs | 121 us / 340 us / 1.4 ms | 63 us / 323 us / 2.3 ms |
| Speech start to VAD detection | 140 ms | 140 ms |
| VAD detection to the TTS stopping (barge-in) | 17 ms | 34 ms |
| Transcript | full sentence | full sentence |
| Receptor CPU once idle (3 s) | 0 ticks | 0 ticks |

The barge-in is well inside `realtime.rs`'s 50 ms budget. Parler-TTS tiny is slower than real time on this box
(first 0.5 s chunk after about 3 s), so speech was produced in bursts. Runs: [`2026-12-02_044650Z_runtime-nns-duplex-real_7e2eed8`](../../HistoryTest/runs/2026-12-02_044650Z_runtime-nns-duplex-real_7e2eed8/RUN.md),
[`2026-12-02_044724Z_runtime-nns-duplex-real_7e2eed8`](../../HistoryTest/runs/2026-12-02_044724Z_runtime-nns-duplex-real_7e2eed8/RUN.md); first attempt (test design fault, Whisper inside the ears
receptor) [`2026-12-02_044559Z_runtime-nns-duplex-real_7e2eed8`](../../HistoryTest/runs/2026-12-02_044559Z_runtime-nns-duplex-real_7e2eed8/RUN.md). Library tests 886 passed
[`2026-12-02_045300Z_runtime-nns_7e2eed8`](../../HistoryTest/runs/2026-12-02_045300Z_runtime-nns_7e2eed8/RUN.md).
Open: wire one mux session per realtime socket when `UNX-RUN-11`'s transport lands; weighted fairness between
sessions sharing a receptor.

### 7.17 `NNS-9` elastic precision (2026-12-02, 4 vCPU cloud, 15 GB RAM)

`neuro_elastic.rs`, `NEXUS_NNS_ELASTIC=budget=<GiB>` (off by default; `NexusEngine::set_elastic_budget`,
`elastic_stats`). The budget is split in half. The most used routed experts (decayed use counts, rebuilt every 4,096
expert uses) run from the model file at full precision within one half. The others run from `Q4_0` copies built in
RAM on first use, within the other half (LRU). When elastic precision starts, and whenever an expert leaves the hot
set or gets a copy, its file pages are handed back to the OS (`madvise(MADV_DONTNEED)`; no-op on Windows, where the
OS still evicts clean file pages). Off, and a budget large enough for every expert, are bit-identical (tested).
Applies to experts stored as separate `Q8_0` tensors and to the ungated path (an `sffn` / `sdown` gate keeps experts
at full precision).

Granite 4.0 H Tiny Q8_0 (7.4 GB file), 199-token passage, one process per setting:

| Budget | Perplexity | ms / token | Resident memory at the end | Cold expert runs |
|---|---|---|---|---|
| off | 10.794 | 262 | 7,100 MiB | - |
| 6 GiB | 10.705 | 329 | 5,535 MiB | 8 % |
| 4 GiB | 10.680 | 358 | 5,188 MiB | 23 % |
| 2 GiB | 10.911 (+1.1 %) | 558 | 3,257 MiB | 48 % |

Quality holds: 4-bit copies of the less used experts move perplexity by about 1 % either way. Memory follows the
budget: 2 GiB settles at 3.3 GB against 7.1 GB, the rest being attention, Mamba and shared weights. The price is
speed: the copies are built on the CPU, and at 2 GiB the cold experts do not fit their half, so copies are rebuilt
(2.1x slower). The **peak** stays at the file size here, because loading reads every page once (7,093 MiB right after
load); a model larger than RAM cannot be held that way anyway, but the load-time read should become optional before
this helps small machines. Runs: [`2026-12-02_052900Z_runtime-nns-elastic-real_c0c1910`](../../HistoryTest/runs/2026-12-02_052900Z_runtime-nns-elastic-real_c0c1910/RUN.md) (final), [`2026-12-02_051230Z_runtime-nns-elastic-real_c0c1910`](../../HistoryTest/runs/2026-12-02_051230Z_runtime-nns-elastic-real_c0c1910/RUN.md) and [`2026-12-02_050030Z_runtime-nns-elastic-real_c0c1910`](../../HistoryTest/runs/2026-12-02_050030Z_runtime-nns-elastic-real_c0c1910/RUN.md) (earlier policies whose hot set churned);
tests [`2026-12-02_053700Z_runtime-nns_c0c1910`](../../HistoryTest/runs/2026-12-02_053700Z_runtime-nns_c0c1910/RUN.md) (903 passed).

Update 2026-12-02: the survey for part 2 found that the 671B on the owner's PC is a fused `Q4_0` split GGUF (all
expert tensors file-backed), so it is eligible; what it needed was a lower-bit copy that does not live in RAM. See 7.18.

### 7.18 `NNS-9` part 2: 2-bit copies and the on-disk sidecar (2026-12-02, cloud)

`Q2A` (NEXUS-internal, copies only): per 32 weights an f16 scale, an f16 minimum and 2-bit codes, 3 bits per
weight, fitted by least squares. `NEXUS_NNS_ELASTIC=budget=<GiB>,bits=2` builds `Q2A` copies of `Q8_0` experts;
`Q4_0` experts always get `Q2A` copies. `nexus-runtime elastic sidecar` writes every routed expert's `Q2A` copy into
one `.q2a` file (index with SHA-256, model identity, validated ranges); `NEXUS_NNS_ELASTIC_SIDECAR` makes cold
experts read from that read-only mapping, so nothing is built or held in RAM and a cold expert reads a third fewer
bytes than its `Q4_0` original. Feature page: [neuro-synaptic-elastic.md](../features/neuro-synaptic-elastic.md);
command: [elastic.md](../commands/elastic.md).

Granite 4.0 H Tiny Q8_0, same test as 7.17 (off: 10.794, 262 ms/token, 7,100 MiB). Sidecar: 2,560 experts, 6.42 GB
to 2.26 GB in 35 s; `verify` intact.

| Setting | Perplexity | ms / token | Resident at the end |
|---|---|---|---|
| 2 GiB, 4-bit RAM copies | 10.911 (+1.1 %) | 574 | 3,257 MiB |
| 2 GiB, 2-bit RAM copies | 11.868 (+9.9 %) | 1,016 | 3,296 MiB |
| 2 GiB, sidecar | 11.868 (+9.9 %) | 348 | 3,817 MiB |
| 4 GiB, sidecar | 11.286 (+4.6 %) | 319 | 4,545 MiB |
| all cold, sidecar | 13.248 (+22.7 %) | 437 | 2,770 MiB |

The sidecar gives exactly the 2-bit RAM-copy answers and is the fastest elastic mode (nothing is rebuilt), but 2-bit
costs far more quality than 4-bit on this model, and with everything in RAM it is still slower than off. Its case
is a model larger than RAM, where reads dominate: the 671B (about 370 GB of `Q4_0` experts, about 250 GB as `Q2A`,
96 GB RAM), which needs the PC run. Runs: [`2026-12-02_063600Z_runtime-nns-elastic-real_6895482`](../../HistoryTest/runs/2026-12-02_063600Z_runtime-nns-elastic-real_6895482/RUN.md) (partial: works, quality cost),
[`2026-12-02_065820Z_runtime-nns_1a757ec`](../../HistoryTest/runs/2026-12-02_065820Z_runtime-nns_1a757ec/RUN.md) (907 passed).

**671B on the owner's PC (2026-12-02).** Sidecar: 14,848 experts, 367.8 GB of `Q4_0` to 245.2 GB of `Q2A` in 56 min,
`verify` intact in 10 min ([`2026-12-02_071500Z_runtime-nns-elastic-671b_72bace3`](../../HistoryTest/runs/2026-12-02_071500Z_runtime-nns-elastic-671b_72bace3/RUN.md)). One prompt, 7 generated tokens, token by token:

| Setting | First token | Total | Decode | Read from disk | Peak working set |
|---|---|---|---|---|---|
| off | 164.5 s | 385.3 s | ~0.029 tok/s | ~188 GB | 79.8 GB |
| 40 GiB + sidecar | 240.7 s | 342.6 s | ~0.067 tok/s | ~113 GB | 81.9 GB |
| 8 GiB + sidecar | 236.6 s | 343.7 s | ~0.062 tok/s | ~66 GB | 81.9 GB |

Same answer in all three. Decoding is about 2.2x faster and disk reads fall 40-65 %, but the first token is ~72 s
later (each expert's first use reads the file and the sidecar) and the working set still reaches ~82 GB on Windows
even with `VirtualUnlock` (file-backed, reclaimable pages; private memory 2.3 GB). Open: skip the full-precision
read for cold experts on first use, and find out why Windows keeps the released pages in the working set.
Run: [`2026-12-02_094942Z_runtime-nns-elastic-671b_f724e83`](../../HistoryTest/runs/2026-12-02_094942Z_runtime-nns-elastic-671b_f724e83/RUN.md).

### 7.19 `NNS-9` part 3: faster 2-bit kernel and opt-in sidecar cold start (2026-12-05, cloud)

The 671B first-token delay (7.18) had two suspects. First, the `Q2A` matvec was 4x slower than the `Q4_0` one
(9.1 ms vs 2.2 ms per expert matrix): it is now a 256-entry lookup table (one byte of codes to four offsets) and runs
rows in parallel for matrices of 65,536 weights or more, 1.9 ms with the same results (perplexity with every expert
cold is unchanged at 13.248). Second, each expert's first use read its full-precision bytes before it could go cold.
`NEXUS_NNS_ELASTIC_COLD_START=1` (or `Engine::set_elastic_cold_start`) makes experts the sidecar holds start cold
until the first rebalance (4,096 expert uses), so that read is skipped.

Granite 4.0 H Tiny Q8_0, same test as 7.17 (off: 10.794, 256 ms/token):

| Setting | Perplexity | ms / token (was) | Resident at the end |
|---|---|---|---|
| 2 GiB, sidecar | 11.868 (+9.9 %) | 249 (348) | 3,819 MiB |
| 4 GiB, sidecar | 11.286 (+4.6 %) | 225 (319) | 4,547 MiB |
| 2 GiB, sidecar, cold start | 12.405 (+14.9 %) | 251 | 3,913 MiB |
| 4 GiB, sidecar, cold start | 12.189 (+12.9 %) | 256 | 4,852 MiB |

With the new kernel the sidecar is as fast as elastic off at 2 GiB and 12 % faster at 4 GiB, with the same answers
as before. Cold start costs 4-8 % more perplexity on Granite, because the hot set is then chosen by the first
rebalance instead of by first use, so it is off by default (`NNS-SR-1`) and meant for models far larger than RAM.
671B on the owner's PC (main 5c997777, 8 GiB + sidecar, run [`2026-12-05_212000Z_runtime-nns-elastic-671b_5c99777`](../../HistoryTest/runs/2026-12-05_212000Z_runtime-nns-elastic-671b_5c99777/RUN.md)):
cold start off 381.6 s first token, ~0.034 tok/s; on 339.7 s, ~0.014 tok/s; same answer. Not comparable with 7.18:
another process held ~16.5 GB and committed memory started at 51-58 GB (25 GB on 2026-12-02), so both runs read
~230 GB instead of ~66 GB. Cold start cut the first token by 42 s but slowed decoding 2.4x. Open: a clean re-run
with nothing else loaded, and printing the elastic counters from the CLI.
Run: [`2026-12-05_150644Z_runtime-nns-elastic-real_43c06de`](../../HistoryTest/runs/2026-12-05_150644Z_runtime-nns-elastic-real_43c06de/RUN.md).

### 7.21 `NNS-11` part 2: patch-level reuse inside the vision encoder (2026-12-07, cloud, negative)

`NEXUS_NNS_TOKEN_REUSE=<relative tolerance>` (or `set_token_reuse`), SigLIP encoders only (Gemma 3, SmolVLM),
off by default. The encoder keeps the last frame's per-layer state. In the next frame of the same size, each layer
recomputes Q/K/V only for patches whose block input moved by more than the tolerance, runs attention and the output
projection for every patch, and recomputes the MLP only for patches whose MLP input moved. A first version that also
skipped attention for unchanged patches was 18x faster on a still picture, but changes could not spread: once a small
box moved, cosine fell to 0.96 and 28 of 30 captions changed. It was replaced.

SmolVLM-256M, captions of 16 greedy tokens:

| Clip | Tolerance | Rows recomputed | Speed-up | Token cosine (min) | Captions unchanged |
|---|---|---|---|---|---|
| Still frame, 40 px box moving (30 frames) | 0.02 | 58.7 % | 1.18x | 0.9992 | 23 / 30 |
| | 0.05 | 34.9 % | 1.49x | 0.9973 | 22 / 30 |
| | 0.1 | 17.4 % | 1.74x | 0.9869 | 10 / 30 |
| | 0.2 | 7.4 % | 1.85x | 0.9721 | 1 / 30 |
| Big Buck Bunny, 10 frames/s (100) | 0.05 | 97.3 % | 0.94x | 0.9980 | 92 / 100 |
| | 0.1 | 84.3 % | 1.08x | 0.9925 | 66 / 100 |

Negative: a change anywhere moves every patch's activations through attention, so even a small moving object makes
most rows recompute, and the small model's greedy captions react to cosine changes of 0.001. Whole-frame reuse
(7.14) stays the better trade. Kept as an opt-in tool; not recommended. Run: [`2026-12-07_090643Z_runtime-nns-tokens-real_2a5c81c`](../../HistoryTest/runs/2026-12-07_090643Z_runtime-nns-tokens-real_2a5c81c/RUN.md).

### 7.22 `NNS-5` part 2: trained neuron predictor (2026-12-07, Qwen2.5 0.5B Instruct Q8_0, 4 vCPU cloud, negative)

`tpred=<keep>` (`neuro_trained_predictor.rs`): per dense FFN layer a Deja Vu style network
`x -> ReLU(W1 x + b1) -> W2 h + b2` (rank 64) is trained in-process with AdamW on the binary cross-entropy of
top-50 % labels of the exact `|act(gate . x) * (up . x)|`. FFN inputs are recorded with `set_ffn_capture`
(4096 wikitext-2 tokens through the batched path, 25 s); inputs are standardised per feature and the scaling is folded
into `W1` / `b1`. Training took 386 s. Evaluation: 512 later tokens of the same file (never trained on), decode.

| Setting | Perplexity | Next-token agreement | ms / token |
|---|---|---|---|
| off | 19.18 | 1.000 | 23.0 |
| `pred=0.75` | 19.69 | 0.867 | 32.5 |
| `sffn=0.75` | 19.63 | 0.916 | 47.3 |
| `tpred=0.75` | 21.21 | 0.844 | 31.8 |
| `tpred=0.6` | 24.55 | 0.736 | 26.9 |
| `tpred=0.5` | 27.19 | 0.678 | 27.7 |

Only 8 of 24 layers (9 to 16) trained; the other 16 fits diverged and those layers ran dense. On the trained layers the
predictor found 62 to 65 % of the true top half of the neurons (chance is 50 %) and 64 to 68 % of their magnitude:
this SwiGLU model has little contextual sparsity for a small predictor to find. Speed is the bigger finding: since the
latency and runtime-methods kernels landed, dense decode on this machine (23 ms / token, was 82 on 2026-12-01) is
faster than every sparse FFN path (`pred`, `sffn`, `tpred`), because the row-gather and input-major kernels did not
get the same work. The plan's bar (better speed than `NNS-1` at equal perplexity) is not met; `tpred` stays as an
off-by-default research mode. Re-checking `pred` / `sffn` against the new dense kernels on the PC is in section 7.20.
Run: [`2026-12-07_213324Z_runtime-nns-tpred-real_5f10da1`](../../HistoryTest/runs/2026-12-07_213324Z_runtime-nns-tpred-real_5f10da1/RUN.md).

### 7.23 `NNS-7` part 2: DeepCache inside the U-Net (2026-12-07, SD 2.1-base, 512 x 512, 20 DDIM steps, guidance 7.5, 4 vCPU cloud, negative)

`deep=<n>[:<depth>]` (`unet_deepcache.rs`): a full step runs the whole U-Net and keeps every up-block output; the
other steps run only the outer `depth` down and up blocks with this step's latent, timestep and text, and take the
deeper features from the last full step. The U-Net is candle's SD 2 U-Net reproduced with access to its blocks; a
unit test shows its plain `forward` is bit-identical to candle's type, and the real run checked off == `generate`.
Same three prompts as 7.12; means, PSNR and mean absolute difference (0-255) against off (328 s per picture; it was
435 s on 2026-12-01).

| Setting | Steps not run in full | Speed-up | PSNR (min) | Mean abs. diff. |
|---|---|---|---|---|
| `adaptive=0.1` (part 1) | 10.7 / 20 | 1.94x | 25.7 dB (19.2) | 10.8 |
| `deep=3` | 11 | 1.36x | 22.0 dB (17.1) | 15.0 |
| `deep=3:2` | 11 | 1.16x | 23.6 dB (18.7) | 11.9 |
| `deep=5` | 13 | 1.45x | 19.4 dB (15.1) | 20.9 |

On CPU a depth-1 shallow pass still costs about 60 % of a full pass: the outer blocks work at 64 x 64 with attention
over 4096 positions, which is most of the U-Net's work (DeepCache's GPU gains come from the deep blocks being a larger
share there). The deep modes were also further from the off picture than reusing the whole prediction, and changed
background texture (the wood planks behind the apple turned vertical). Negative: `adaptive=0.1` stays the
recommended setting; `deep` stays an opt-in research mode. Run:
[`2026-12-07_225346Z_runtime-nns-deepcache-real_50c8359`](../../HistoryTest/runs/2026-12-07_225346Z_runtime-nns-deepcache-real_50c8359/RUN.md).

### 7.24 `NNS-10` decode profile before fused hot-layer kernels (2026-12-07, Qwen2.5 0.5B Q8_0, 4 vCPU cloud)

`perf record` of 200 greedy decode tokens (36.8 tok/s, default kernels and spin pool), by symbol:

| Where | Share of samples |
|---|---|
| Q8_0 exact matvec kernel (`q8_exact_tb`) | 69.6 % |
| Pool workers waiting at the per-projection barrier (`spin_pool::worker` outside the kernel) | 17.4 % |
| Pool dispatch | 3.3 % |
| SHA-256 of the model at load (not decode) | 2.5 % |
| Batched prefill kernel | 1.5 % |
| Attention (scores and values) | 0.9 % |
| Everything else (norms, activations, RoPE, sampler, confidence tracker, allocation) | under about 3 % |

Fusing elementwise steps into the projections (the "fused hot-layer kernels" of this task) can therefore save at most
about 3 % of decode, less than the noise of single runs, so they are not built. Gate and up already share one pool
dispatch (`LAT-8`). The time is in the matvec kernel itself (runtime-methods `RTM-5` / `RTM-6`) and in workers
waiting at barriers (17 %, the latency thread's spin pool: uneven shards or too many small dispatches per layer).
Run: [`2026-12-07_230606Z_runtime-nns-profile_970bb21`](../../HistoryTest/runs/2026-12-07_230606Z_runtime-nns-profile_970bb21/RUN.md).

### 7.20 Checks for the later full PC test pass (listed 2026-12-07)

PC runs are paused until one full local pass of every thread's checks (owner, 2026-12-07). The fused 671B GGUF that
7.18 and 7.19 used was deleted on 2026-12-06 to free space, so its sidecar `ds671b.q2a` no longer matches any model.
NNS checks for that pass, in order (CPU only, nothing else heavy running):

1. Build a new sidecar for `A:\nexus-tests\nt14\model\deepseek-v3-671b.nexus` (read the model read-only; write the
   sidecar elsewhere on A:), then `elastic verify` it. About 1 h.
2. 671B, same prompt and limits as 7.18: elastic off; `budget=8` + sidecar; the same with
   `NEXUS_NNS_ELASTIC_COLD_START=1`. Record first token, decode, disk read, peak working set and the
   `[nexus-runtime] elastic ...` counter line. About 30 min.
3. Windows working set (open since 7.18): during step 2, log the working set every 10 s to see whether it grows
   during load, prefill or decode, and whether released pages ever leave it.
4. Granite 4 Tiny `real_moe_model_elastic_row` with the sidecar at 2 and 4 GiB on Windows, to compare with the cloud rows
   in 7.19.
5. `cargo test --release -p nexus-runtime` on Windows (all NNS tests, including the Windows `release_range` path).
6. (Added 2026-12-07 after the pass started; next pass.) `nns_gate.rs::real_model_gate_quality_and_speed` with
   `NEXUS_NNS_SETTINGS=off,pred=0.75,sffn=0.75` and `nns_tpred.rs::real_model_trained_predictor` on Qwen2.5 0.5B and
   Phi-4-mini Q8_0, to see whether the sparse FFN paths still lose to the new dense kernels on the 5900X (section 7.22).

## 8. Coordination

- Rubik's Cube plan (`RCR-*`): owns the slice lattice, session contexts, scheduler, mid-prompt mailbox, per-session
  adapters, cube folding and NUMA pinning. NNSR builds on those and does not duplicate them. Agreed 2026-11-30: NNS-1
  stays inside `run_dense_mlp_block` and the kernels, so it does not conflict with `RCR-1` moving the layer loop.
- Omnimodal generative cortex plan (`OGEC-*`, `OMNIMODAL-GENERATIVE-CORTEX-PLAN.md`), agreed 2026-12-01: OGEC owns the
  output side (few-step samplers, per-patch freezing in the sampler loop, tiled and tiny VAE decode, streaming audio
  output, video keyframe plus delta generation, output rings, cross-modal clock). NNSR keeps `NNS-7` (inside the U-Net
  forward only), `NNS-11` (input-side delta reuse) and the `.nxn` parser. Generator weights stay ordinary `.nxm`
  components or diffusers folders (spec `.nxn` v1.1 sections 7 and 8 are not adopted, per `NNS-D1`); `.nxn` may carry
  a small numbers-only efferent profile record (thresholds such as `tau_vis`), validated like `GateProfile`.
- Mid-prompt injection plan (`MPI-*`, `MID-PROMPT-INJECTION-PLAN.md`), agreed 2026-12-01: `.nxn` holds no runtime state
  (`NNS-D1`), so injection needs no reset of it. `NNS-4` caches hold only whole-input encoder outputs (never KV or
  context), so injected content cannot hit a stale entry. Rule for `NNS-5` (ThalamusMux): it only routes and wakes,
  never changes an output, and any per-session state lives in the `RCR` session context so it snapshots with the
  session. The gate covers the token-by-token path only until `NNS-2` gates batched prefill.
- Native runtime plan (`NRT-*`): architecture coverage; NNSR tasks that need a family wait for its `NRT` stage.
- Formats plan: direct loading of other formats; `.nxn` profiles key on canonical tensor names so they work for every
  loader.
