# Omnimodal Generative Efferent Cortex (OGEC): engineering plan, goals and tasks

*Started 2026-12-01 at the owner's request ("go over this and properly assign to a thread to start planning and
brainstorming and start working on this"). Thread "Plan the omnimodal generative cortex". Branch of the first PR:
`claude/project-thread-b2su6m`.*

**Source spec** (written by the owner):
[`omnimodal_generative_efferent_cortex_continuous_synthesis_specification.md`](../architecture/rubiks-cube-runtime/omnimodal_generative_efferent_cortex_continuous_synthesis_specification.md)
("the spec" below). It builds on the Rubik's Cube runtime ([`RUBIKS-CUBE-RUNTIME-PLAN.md`](RUBIKS-CUBE-RUNTIME-PLAN.md),
ids `RCR-<n>`) and the Neuro-Synaptic runtime and `.nxn` container ([`NEURO-SYNAPTIC-PLAN.md`](NEURO-SYNAPTIC-PLAN.md),
ids `NNS-<n>`). Native per-architecture engines are in [`NATIVE-RUNTIME-PLAN.md`](NATIVE-RUNTIME-PLAN.md) (`NRT-<n>`).

Ids in this plan: tasks `OGEC-<n>`, mechanisms `OGEC-M<n>`, spec claims to measure `OGEC-C<n>`, goals `OGEC-G<n>`,
decisions `OGEC-D<n>`, security rules `OGEC-SR-<n>`.

Same rule as the other runtime plans: a task is **done** only when a native NEXUS run on real model files is archived
in `HistoryTest/`, with quality measured against the same model with the mechanism off. A speed number without a
quality number does not count, and a number from Ollama, llama.cpp, PyTorch or diffusers is a reference, not evidence.

---

## 0. Summary in plain words

The spec describes one resident model that "thinks" once and then drives light output heads for text, pictures,
video and voice, with very few diffusion steps, skipped work on parts of the output that do not change, small
streaming decoders, instant interruption, and one clock that keeps sound and picture in sync.

Every piece has real published work behind it, but the spec mixes three kinds of statement:

1. **Engineering we can build on today's models** (lazy-loading generator parts, tiled and tiny decoders, streaming
   audio in short chunks with instant cancel, timestamps on every output chunk, few-step samplers for models that
   were distilled for it). These are most of the task list.
2. **Things that need a model trained for them** (one backbone that emits image latents, audio frames and text from
   one shared state; joint audio-video generation with built-in lip sync). No existing model in the runtime can do
   this without training. They are research tasks with a published model to start from.
3. **Numbers that are targets, not measurements** (0 bytes idle memory, sub-15 ms first audio, a vocoder frame in
   0.8 ms, real-time video at the cost of one image, more than 85 % of pixels predictable). Section 2 lists each one
   as a claim `OGEC-C<n>` with how we will measure it. None is accepted until measured.

The first measured tasks are in section 9 (`OGEC-6` native speech in 9.5): `OGEC-1` (tiled decoding bounds memory but is lossy and slower; the TAESD tiny decoder is 9x to 11x faster for previews) and `OGEC-2` (patches do not converge early in a 4-step sampler; claim `OGEC-C3` not supported as written).

---

## 1. Mechanisms in engineering terms

| Id | Spec name | What it means in engineering terms | Closest published work (reading list; not yet reproduced here) | Honest expectation |
|---|---|---|---|---|
| `OGEC-M1` | Unified latent-spike workspace `Z_assoc` + efferent motor columns | One backbone (an LLM) produces a hidden state that conditions small modality heads: text tokens, image latents, audio codec frames. | Chameleon (2024, one token stream for text and image), Transfusion (2024, next-token + diffusion in one transformer), Show-o (2024), Janus / Janus-Pro (2024-25), Emu3 (2024), BAGEL (2025), MetaQueries / BLIP3-o (2025, LLM state feeds a diffusion decoder), Qwen2.5-Omni "Thinker-Talker" (2025, LLM state drives a speech head), Moshi (2024). | Real, but **only for models trained this way**. Our text models cannot produce image latents. Two buildable paths: run an existing unified model natively (research, large), or a small trained connector from an LLM's hidden state to an existing generator's conditioning (MetaQuery style, trained with the native LoRA trainer). |
| `OGEC-M2` | Efferent thalamic dispatcher; cold modalities in `mmap` | Generator components (U-Net, VAE, vocoder, codec) are loaded on first request, kept while used, and released under memory pressure; text sessions are never blocked while a component loads. | Lazy loading / model offloading (diffusers `enable_model_cpu_offload`, Ollama keep-alive), our `memory_arbiter.rs`. | Real. Idle cost of an unloaded component goes to near zero, but **the first request pays the load time**: for SD-Turbo that is several seconds and ~5 GB read. Our diffusion and music back ends read weights into memory (no mmap, a deliberate security choice), so "0 bytes, instant" is not true as written; measured as claim `OGEC-C1`. |
| `OGEC-M3` | 1-4 step rectified flow-matching | Few-step samplers for models distilled for few steps; flow-matching (velocity) samplers for models trained with it. | Rectified Flow / InstaFlow (2022-23), SD3 (2024), FLUX.1-schnell (2024, 1-4 steps, Apache-2.0), SD-Turbo / Adversarial Diffusion Distillation (2023), LCM (2023), SANA-Sprint (2025). | Real for distilled models; we already run SD-Turbo at 1-4 steps. A model **not** distilled for few steps loses quality badly at 1-4 steps, so this is a property of the model, not something the runtime adds. Flow-matching samplers come with the flow models in `NRT-7`. |
| `OGEC-M4` | Lateral-inhibition patch freezing (`‖Δv‖ < τ_vis`) | During steps 2-4, latent patches whose update has stopped changing are frozen and skipped, so compute goes to edges and detail. | Region-adaptive sampling for DiTs (RAS, 2025), token merging for SD (ToMe-SD, 2023), DeepCache (2024, owned by `NNS-7`), Δ-DiT (2024). | Two cautions. (a) Compute is saved only when the network can **skip tokens**: true for diffusion transformers (FLUX, SD3), not for convolutional U-Nets (SD-Turbo), where freezing a patch changes nothing in the cost. (b) With 1-4 steps, each step moves almost every patch a lot, so few may freeze; with 20-50 steps many do. Measured first (`OGEC-2`, claim `OGEC-C3`) before any kernel work. |
| `OGEC-M5` | Tiled micro-VAE decoding | (a) Decode the latent picture tile by tile with overlap, so peak memory follows the tile size; (b) a tiny decoder for previews and streaming. | diffusers `enable_tiling` (tiled VAE), TAESD / TAESDXL tiny autoencoders (2023, MIT). | Real and buildable now. Tiling is **not lossless** for the SD VAE (its mid-block attention and group normalisation see only the tile) and costs extra time for the overlap. The tiny decoder is ~1.2 M parameters and much faster, at lower quality. Measured in `OGEC-1` (section 9). |
| `OGEC-M6` | Predictive video delta synthesis (I-slice / P-slice) | Generate a keyframe fully, warp it forward with motion, and refine only patches with large prediction error. | Video codecs (I/P frames), StreamDiffusion (2023, real-time image-to-image on GPU), CausVid (2024-25) and Self-Forcing (2025, autoregressive few-step video), TokenFlow / FlowVid / Rerender-A-Video (flow-guided consistency). | The idea is sound and close to CausVid / StreamDiffusion, but **all published real-time results are on large GPUs**. On this project's CPUs one SD-Turbo 512 px picture takes about 15 s, so real-time video is not reachable on CPU (already recorded as "CPU video not feasible" for the media back end). Buildable: an image-to-image frame loop with keyframes and masked refinement at low resolution, with measured frames per second and temporal consistency (`OGEC-9`). |
| `OGEC-M7` | Streaming spike-codec audio (25-50 Hz frames) + streaming vocoder | Generate audio as low-rate codec frames (EnCodec 50 Hz, Mimi 12.5 Hz, SNAC, DAC) and decode each frame (or small group) to PCM as soon as it exists. | EnCodec (2022), Mimi / Moshi (2024), SNAC (2024), Vocos (2023), streaming TTS (Kokoro-82M Apache-2.0, StyleTTS 2 family, CosyVoice 2 streaming). | Real. Our MusicGen back end already produces 50 Hz EnCodec frames but decodes them only at the end; streaming the decode is buildable now (`OGEC-4`). Spec numbers (vocoder frame in 0.8 ms, first audio in under 15 ms) are claims `OGEC-C5` / `OGEC-C6`; published full-duplex systems report ~160-200 ms on GPUs. A native in-process TTS does not exist yet (Piper is an external GPL worker by design); this plan takes it (`OGEC-6`, agreed with the native runtime thread). |
| `OGEC-M8` | Instant barge-in on the next 20 ms tick | When the person starts speaking, stop speech generation and drop queued audio within one chunk. | Our `realtime.rs` barge-in state machine (flush budget), OpenAI Realtime-style `response.cancel`, Moshi full duplex. | Real, mostly plumbing. Needs a direct cancel on a running request (the Rubik's Cube thread offered `RunningRequest::cancel()`), chunked audio output, and a measured speech-start-to-silence time (`OGEC-5`). |
| `OGEC-M9` | Synchronised cross-modal lockstep (one clock) | Every output chunk (text token, audio frame, video frame) carries a timestamp on one session clock, so players can align them. | Joint audio-video generators (MM-Diffusion 2023, JavisDiT 2025, Ovi 2025); lip-sync models (Wav2Lip 2020, LatentSync 2024). | Timestamps are engineering and buildable (`OGEC-3`). **"Native lip-sync with zero post-hoc alignment" is only true for a model that generates sound and picture jointly**; with separate speech and video models a lip-sync step is still needed (claim `OGEC-C8`). |
| `OGEC-M10` | `.nxn` v1.1 Sections 7-8 + modular `efferent-*.nxn` shards | Store generator weights and codecs in the `.nxn` file, mounted per modality. | Our `.nxm` component containers and diffusers folders. | Conflicts with `NNS-D1` (`.nxn` is a profile-only, data-only sidecar). Decision `OGEC-D1`: generator weights stay ordinary `.nxm` components or diffusers folders, loaded on demand (`OGEC-M2`); the Neuro-Synaptic thread reserves a small numbers-only "efferent profile" record in `.nxn` for thresholds such as `τ_vis` (field list in section 6). |

Corrections to the spec as written:

1. **"0 FLOPs on static backgrounds" in a U-Net**: convolutional U-Nets process every position every step; skipping
   requires a transformer back end or a cached-feature scheme (`NNS-7`). Kept as a DiT-only optimisation.
2. **`.nxn` v1.1 header**: the spec places `efferent_table_offset` at `0x50` and padding to `0x80`, which overlaps
   fields the base `.nxn` spec already puts there (the Neuro-Synaptic plan found the base header is really 128 bytes).
   The corrected `.nxn` layout is owned by `NNS-6`; we only add a record type.
3. **"Real-time video at the compute budget of one image"** holds only when almost nothing moves; the measured budget
   is `1 keyframe + Σ refined patches`, and with camera motion most patches are refined.

---

## 2. Spec claims that must be measured (not accepted)

| Id | Spec claim | Why it is doubtful | How we will measure it | Task |
|---|---|---|---|---|
| `OGEC-C1` | Idle modality memory "0 bytes active RAM", mounted on demand | Loading costs time and RAM at first use; candle back ends read weights into memory. | RSS of an idle server with all back ends registered, then time and RSS of the first and second image / music request. | `OGEC-7` |
| `OGEC-C2` | 1-4 sparse flow steps match 25-50 dense steps | True only for distilled models. | Fixed-seed SD-Turbo 1/2/4 steps vs a many-step model when `NRT-7` lands; CLIP score and a pairwise image-similarity metric on a fixed prompt set. | `OGEC-2`, `OGEC-8` |
| `OGEC-C3` | Most patches lock early (lateral inhibition) | Few-step samplers move nearly every patch every step. **Measured 2026-12-01: not supported for SD-Turbo (section 9.2).** | Per-patch update norms across steps on real SD-Turbo runs: fraction under several `τ_vis`, and the picture change when those patches are frozen. | `OGEC-2` |
| `OGEC-C4` | Tiled micro-VAE decodes without large intermediates | True for memory; not lossless; slower with overlap. | Peak RSS, time, PSNR vs the full decode and vs the original photo. | `OGEC-1` (**measured**, section 9.1: memory yes, lossless no) |
| `OGEC-C5` | Vocoder converts a 20 ms frame in < 0.8 ms | Depends on the vocoder and CPU; EnCodec's decoder is not tiny. | Time per decoded frame group for MusicGen's EnCodec decoder and the native TTS vocoder. | `OGEC-4`, `OGEC-6` |
| `OGEC-C6` | Audio first-byte latency < 15 ms | Includes text encoding, the first generation steps and decode. | Request-to-first-PCM-chunk time, streamed vs whole-clip, for MusicGen and the native TTS. **MusicGen measured 2026-12-01: 3.6 s, not 15 ms (section 9.3). Native TTS measured: 3.3-3.7 s (section 9.5).** | `OGEC-4`, `OGEC-6` |
| `OGEC-C7` | > 85 % of pixels predictable between frames; video at image cost | Scene-dependent; motion breaks it. | Fraction of patches below the error threshold after warping on fixed clips (static, pan, action), and the measured cost per frame. | `OGEC-9` |
| `OGEC-C8` | Native lip-sync with zero post-hoc alignment | Requires a jointly trained audio-video model. | Only testable with a joint model; for separate models, measure the sync offset of timestamped chunks instead. | `OGEC-3`, `OGEC-12` |
| `OGEC-C9` | Barge-in halts speech on the next 20 ms tick | Needs direct cancel and chunked output. | Speech-start event to last audio sample sent, over 20 trials. | `OGEC-5` |

---

## 3. Applicability by model architecture and format

Usefulness: **High**, **Med**, **Low**, **n/a**. Mechanisms: M2 lazy load, M3 few-step sampling, M4 patch freezing,
M5 tiled / tiny decode, M6 video delta, M7 streaming audio, M8 barge-in, M9 timestamps.

| Architecture (examples) | Runs natively today? | M2 | M3 | M4 | M5 | M6 | M7 | M8 | M9 | Where it goes |
|---|---|---|---|---|---|---|---|---|---|---|
| Dense / MoE text LLMs (Llama, Qwen, Gemma, DeepSeek...) = the "linguistic column" | yes (`engine.rs`) | n/a (always resident) | n/a | n/a | n/a | n/a | n/a | **High** (stop speaking = stop the text that feeds TTS) | **High** (token timestamps) | `serving.rs` (cancel, from `RCR`), `stream.rs` (timestamps) |
| Vision-language models (Gemma 3; more in `NRT-5`) | yes (input side) | Med (vision tower on demand) | n/a | n/a | n/a | n/a | n/a | Med | Med | `vision_gemma3.rs` |
| SD U-Net, distilled (SD-Turbo) | yes (`image_diffusion_candle.rs`) | **High** | **High** (already 1-4 steps) | Low (measure only: no compute saved in a U-Net) | **High** | Med (frame loop via img2img) | n/a | Med (cancel between steps) | Med | sampler hook + `ogec_decode.rs` |
| SD 1.5 / SDXL U-Net | planned `NRT-7` | **High** | Med (needs LCM / Turbo variants) | Low | **High** (TAESD / TAESDXL) | Med | n/a | Med | Med | after `NRT-7` |
| Diffusion transformers, flow-matching (FLUX.1-schnell, SD3, SANA) | planned `NRT-7` | **High** | **High** (flow samplers, 1-4 steps for schnell) | **High** (tokens can be skipped) | **High** | **High** | n/a | Med | Med | `OGEC-8` after `NRT-7` |
| Video diffusion (Wan, LTX-Video, CogVideoX; CausVid-style) | no (CPU not feasible at useful size) | High | High | High | High | **High** | n/a | Med | **High** | research `OGEC-12`, PC / GPU only |
| Latent autoencoders (SD KL VAE, TAESD, Flux AE) | yes (VAE inside SD-Turbo) | Med | n/a | n/a | **High** | Med (skip unchanged tiles) | n/a | n/a | n/a | `ogec_decode.rs` |
| Text-to-music, MusicGen (T5 + codec LM + EnCodec) | yes (`audio_musicgen_candle.rs`) | **High** | n/a | n/a | n/a | n/a | **High** (decode frames while generating) | **High** | **High** | `OGEC-4` |
| Text-to-speech, Piper (external GPL process) | yes, out of process | Med (worker start/stop) | n/a | n/a | n/a | n/a | Med (chunk by sentence) | Med (kill the worker output) | Med | `speech_tts_worker.rs` |
| Native TTS (Parler-TTS tiny v1, Apache-2.0: T5 description encoder, codec-token decoder, DAC codec) | no | High | n/a | n/a | n/a | n/a | **High** | **High** | **High** | new `ogec_tts.rs` (`OGEC-6`) |
| Voice conversion kNN-VC (external worker) | yes, out of process | Med | n/a | n/a | n/a | n/a | Med | Med | Med | `voice_clone_worker.rs` |
| Speech-to-text (Whisper), VAD | yes | Med | n/a | n/a | n/a | n/a | n/a (input side, `NNS-4`) | **High** (VAD is the barge-in trigger) | **High** | `speech_vad.rs`, `realtime.rs` |
| Full-duplex speech LMs (Moshi + Mimi), omni models (Qwen2.5-Omni) | no | High | n/a | n/a | n/a | n/a | **High** | **High** | **High** | research `OGEC-11` |
| Unified image+text generators (Janus-Pro, Show-o, BAGEL; MetaQuery connectors) | no | High | Med | Med | High | n/a | n/a | n/a | Med | research `OGEC-10` |

| Format | How OGEC uses it |
|---|---|
| `.nxm` component containers (`UNX`) | Generator components (U-Net, VAE, codec, vocoder) as separately loadable components: the "efferent shards" of the spec (`OGEC-D1`). |
| diffusers folders (safetensors) | What SD-Turbo, TAESD and the VAE use today; loaded with size caps from memory buffers. |
| safetensors single files | TAESD, MusicGen, native TTS weights (after conversion from `.pth` in the sandboxed converter when a model ships only pickles). |
| GGUF | Text backbone only for now; diffusion GGUF (stable-diffusion.cpp style) is a possible later input, not planned. |
| ONNX | Not loaded in process (no ONNX runtime dependency); Piper keeps its external worker. |
| `.nxn` | Numbers-only efferent profile record (thresholds), owned by `NNS-6`. |
| `.nxu` | Connector / adapter weights for `OGEC-10` research, trained with the native LoRA trainer. |

---

## 4. Goals

| Id | Goal | Measured by |
|---|---|---|
| `OGEC-G1` | Picture decoding fits small machines: bounded peak memory at any size, plus a fast preview decoder. | Peak RSS and time per decoder at 512 / 768 px, PSNR vs the full decoder (`OGEC-1`). |
| `OGEC-G2` | Audio starts playing before the clip is finished, and stops within one chunk when the person speaks. | First-audio latency and barge-in silence time (`OGEC-4`, `OGEC-5`, `OGEC-6`). |
| `OGEC-G3` | Every generated output chunk carries a timestamp on one session clock. | Chunk metadata in streamed responses; sync offset test (`OGEC-3`). |
| `OGEC-G4` | Generator components cost nothing until first use and are released under pressure, without blocking text sessions. | Idle RSS, first and second request latency (`OGEC-7`). |
| `OGEC-G5` | Few-step and patch-skipping sampling only where measured to keep quality. | Per-patch convergence profile and fixed-seed quality tables (`OGEC-2`, `OGEC-8`). |
| `OGEC-G6` | Research path toward one backbone driving several output heads, with a measured result or a recorded negative one. | `OGEC-10`, `OGEC-11`, `OGEC-12`. |

---

## 5. Decisions (auto-decided with the recommended option, reversible; owner preference 2026-11-28)

| Id | Question | Decision | Why |
|---|---|---|---|
| `OGEC-D1` | Put generator weights in `.nxn` Sections 7-8 as the spec says? | No. Weights stay `.nxm` components / diffusers folders; `.nxn` gets a numbers-only efferent profile record. | Matches `NNS-D1` (data-only signed sidecar); no duplicated weights; reuses existing verified loaders. |
| `OGEC-D2` | First task? | `OGEC-1` tiled + tiny decode: needs only MIT weights and measures a spec claim directly. | Smallest real step; no licence opt-in needed. |
| `OGEC-D3` | Preview pictures (TAESD) streamed to clients while generating? | Not until each preview passes the image safety gate (`OGEC-SR-1`); previews stay server-side until then. | The content gate checks finished pictures; a preview must not bypass it. |
| `OGEC-D4` | Native TTS model family | Parler-TTS tiny v1 (Apache-2.0, safetensors, about 1 GB), changed 2026-12-01 from "Kokoro-82M class": its graph already exists in candle 0.11.1 and it ships as safetensors, so no converter is needed; it streams codec frames like MusicGen. Kokoro stays a candidate for a faster voice. | Piper is GPL and stays out of process; native streaming needs in-process code. |
| `OGEC-D5` | Where does "one clock" live? | Timestamps on output chunks, using the scheduler's `applied_at()` step counts for text (as the Rubik's Cube thread asked) and sample counts for audio. No change to the ring scheduler. | Keeps the scheduler owned by `RCR`; timestamps are enough for players to align. |

---

## 6. Efferent profile record for `.nxn` (fields handed to `NNS-6`)

Numbers only, validated like `GateProfile` (version, ranges, unknown keys refused):

| Field | Type | Range | Meaning |
|---|---|---|---|
| `version` | u32 | 1 | Record version. |
| `component_digest` | 32 bytes | SHA-256 | Generator component (U-Net / DiT / codec) the numbers were measured on. |
| `steps_default` | u8 | 1..=8 | Measured-safe default step count. |
| `tau_vis` | f32 | 0.0..=10.0 | Patch-freeze threshold on the per-patch update norm (0 = off). |
| `freeze_from_step` | u8 | 1..=8 | First step at which freezing may apply. |
| `decode_tile` / `decode_overlap` | u16 / u16 | 8..=256 / < tile/2 | Measured-safe tiled-decode settings (latent cells). |
| `tau_vid` | f32 | 0.0..=255.0 | Video refinement threshold on warped-patch error (0..255 pixel scale, as measured in `OGEC-9`; was 0..10 before 2026-12-05). |
| `decode_mode` | u8 | 0..=3 | None / full / banded / tiled (added 2026-12-05 after `OGEC-1b`). |
| `video_min_box` | u16 | 0 or 64..=2048, multiple of 64 | Smallest video refine box (added 2026-12-05 after `OGEC-9`). |
| `audio_chunk_frames` | u16 | 0..=250 | Codec frames per streamed audio chunk (0 = not audio). |

Implemented 2026-12-05 as `.nxn` section kind 7 (layout in `docs/files/nxn-format.md`); the component digest is the
`.nxn` header's `base_sha256`, so it is not repeated in the record; 0 means "not applicable" for the step, tile,
video and audio fields.

---

## 7. Tasks

| Id | Task | Where | Depends on | Done when | Status |
|---|---|---|---|---|---|
| `OGEC-0` | This plan; coordination with `RCR`, `NNS`, `NRT` threads. | `docs/roadmap/` | none | Plan merged. | **done** 2026-12-01 |
| `OGEC-1` | Tiled decoding with feathered overlap (any latent decoder) and the TAESD tiny decoder on candle; measurement harness. | `ogec_decode.rs` (`decode_tiled`, `TinyDecoder`), `examples/ogec_decode_bench.rs`, `tests/real/runtime/ogec_decode_measure.py` | none | Time, peak RSS and PSNR for full / tiled / tiny on real photos and MIT weights, archived. | **done** 2026-12-01 (section 9.1) |
| `OGEC-1b` | Make tiling closer to lossless: global group-norm statistics shared by all tiles (two passes), larger overlap where it pays; then wire a decode choice into SD-Turbo (`full` / `tiled` / `tiny-preview`) as a small hook. | `ogec_decode.rs`, small hook in `image_diffusion_candle.rs` (agreed with `NRT`) | `OGEC-1` | Tiled PSNR vs full above 35 dB at lower peak memory than full, archived. | done 2026-12-01: banded decode gives identical pixels at 55-59% less decode memory; shared-statistics tiles measured and not adopted (section 9.10); `tiny-preview` choice moves to `OGEC-9` / `OGEC-14` |
| `OGEC-2` | Per-patch convergence profiler for SD-Turbo: per-step, per-patch update norms; fraction under `τ_vis`; picture change if frozen. | sampler-loop hook in `image_diffusion_candle.rs`, `ogec_sampler.rs` | none (SD-Turbo fetched by opt-in) | Table on a fixed prompt set, archived; decides whether `OGEC-M4` is worth building for U-Nets. | **done, mostly negative** 2026-12-01 (section 9.2): no early convergence; not worth building for U-Nets; re-test on DiTs in `OGEC-8` |
| `OGEC-3` | Output chunk envelope: one session clock, timestamps on text tokens (from `applied_at()`), audio sample offsets and picture / frame ids; JSON stream fields. | `stream.rs`, new `ogec_output.rs` | `RCR-4` (merged) | Streamed responses carry monotonic timestamps; test checks ordering and offsets. | done (2026-12-01): audio (#388) and text (`nexus_timestamps`, `nexus_clock` {seq, tokens, t_ms}); picture / frame ids follow with `OGEC-9` |
| `OGEC-4` | MusicGen streaming decode: decode EnCodec frames in groups while the LM generates; stream PCM chunks; cancel between groups. | `audio_musicgen_candle.rs` (generate loop), `audio_produce.rs` | `OGEC-3` | First-audio latency vs whole-clip latency and the difference of the joined stream vs one-shot decode, archived. | **done** 2026-12-01 (section 9.3); the HTTP stream route `POST /v1/nexus/audio/generate/stream` is served (`OGEC-3`) and Studio plays it while it streams (`OGEC-14`) |
| `OGEC-5` | Barge-in end to end: VAD speech start cancels the running response and drops queued audio chunks. | `speech_vad.rs` (`StreamingVad`), new `ogec_barge.rs`, `ogec_tts.rs` (cancel flag), `ogec_speech.rs` | `OGEC-3`, `OGEC-4` or `OGEC-6` | Speech-start to silence time over 20 trials, archived. | [x] Closed 2026-12-12 (partial-row review): barge-in end to end measured over 20 trials (section 9.9); the realtime socket exists (`realtime_ws.rs`) and the desktop side is OGEC-14. no remaining work. Earlier status: done (2026-12-01, section 9.9); the realtime channel itself (`UNX-D6`) and the desktop UI (`OGEC-14`) are still to come |
| `OGEC-6` | Native streaming TTS (Parler-TTS tiny v1, Apache-2.0) on candle, chunked like the music stream, through the text gate (text and voice description) and provenance mark; `/v1/audio/speech` uses it when no Piper worker is installed. | `ogec_tts.rs`, `ogec_speech.rs`, `server.rs` / `unx_routes.rs` routes | `OGEC-3` | Word error rate with Whisper tiny, first-audio latency, real-time factor, archived (section 9.5); comparison with Piper on the owner's PC still to do. | done (2026-12-01) |
| `OGEC-6b` | Speed up native speech: description attention computed once per request; optional Q8_0 decoder layers (output heads f32); smaller codec context for streaming. | `ogec_tts.rs` (`FastDecoder`, `Precision`), `ogec_speech.rs` | `OGEC-6` | Real-time factor, first audio and Whisper WER before/after, archived (section 9.6). | done (2026-12-01); Piper comparison on the owner's PC done (section 9.8) |
| `OGEC-6c` | Native fast voice: a non-autoregressive VITS / Piper-class model on candle inside NEXUS, so speech is faster than real time on CPU without an external process. | new `ogec_vits.rs` | `OGEC-6` | Real-time factor below 1 on 4 vCPU and Whisper WER no worse than Parler on the 9.5 sentences, archived. | done 2026-12-06: VITS (vits-ljs, MIT) + native CMUdict pronunciation; RTF 0.39 whole / 0.50 streamed, first audio 0.35 s, WER 0.03 vs Parler 0.38; default engine of the speech routes (section 9.14) |
| `OGEC-7` | Lazy generator components: load on first request, release under `memory_arbiter.rs` pressure or idle timeout; text sessions never wait. | `image_produce.rs`, `audio_produce.rs`, `memory_arbiter.rs` | none | Idle RSS, first vs second request time, archived (claim `OGEC-C1`). | done 2026-12-01: release on idle timer or low free memory, status route; section 9.11 |
| `OGEC-8` | Flow-matching samplers and DiT token skipping (`OGEC-M4` for transformers) on FLUX.1-schnell / SD3-class models. | `ogec_sampler.rs` | a native diffusion-transformer engine with a velocity (flow-matching) model; `NRT-7` as closed delivers SD 2.1 and SDXL U-Nets only, and no row plans a DiT engine yet | Fixed-seed quality vs speed table, archived. | blocked: no DiT / flow-matching engine in the runtime (checked on main 2026-12-22; FLUX.1-schnell at 12 B parameters also does not fit the 15 GB cloud machine). The part `NRT-7` did unblock is done as `OGEC-8a` (section 9.24): many-step patch profile and the few-step vs many-step check. 2026-12-26: a native diffusion transformer (Sana-Sprint, `LTX-E31`) is being built in another branch; this row starts when it is on main |
| `OGEC-9` | Video frame loop: keyframe + warped image-to-image frames with masked refinement at low resolution; temporal consistency and fps measured. | new `ogec_video.rs` | `OGEC-2`, SD-Turbo img2img (exists) | fps, refined-patch fraction (claim `OGEC-C7`), frame-to-frame consistency on fixed clips; PC run on A: as well. | [x] Closed 2026-12-12 (partial-row review): video loop built and measured (clips 7.7x, pan 2.3x, steadier than per-frame). remaining work: PRC-28 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: partial 2026-12-05: loop built and measured (section 9.12); still clips 7.7x, pan 2.3x and steadier than per-frame; moving objects leave a trail, so `OGEC-9b` (occlusion handling) and the PC run on A: remain |
| `OGEC-9b` | Occlusion-aware video loop: detect uncovered background and moving objects (forward-backward motion check), refine them with context, keyframe on scene cuts; PC run on A:. | `ogec_video.rs` | `OGEC-9` | Moving-object clip steadier than per-frame with no visible trail, archived. | [x] Closed 2026-12-12 (partial-row review): occlusion-aware loop built; refine boxes cut the trail (14.8 -> 17.6 dB). remaining work: PRC-29 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: partial: loop faults fixed (proxy 37.6 -> 52.6 dB); 2026-12-07 refine boxes at strength 0.2 cut the SD-Turbo trail (swept area 14.8 -> 17.6 dB) and steady pans, at the same cost (section 9.15); faint traces remain; PC run on A: remains. 2026-12-22: PC run failed (13.1 dB), fixed by the look-ahead plate (section 9.23); PC recheck passed (26.19 dB, bar 21 dB) |
| `OGEC-10` | Research: one backbone driving an image generator (MetaQuery-style connector from an LLM hidden state to the U-Net text conditioning, trained with native LoRA). | `lora_train.rs`, `ogec_connector.rs` | `NRT-9`, `OGEC-1b` | CLIP score vs the plain text encoder on a fixed prompt set; adopted only if it is not worse. | blocked 2026-12-07 after research (section 9.20): needs a native diffusion trainer and a GPU slot. Checked again 2026-12-26: unchanged |
| `OGEC-11` | Research: full-duplex speech model (Moshi / Mimi class) natively. | new engine | `OGEC-5`, `NRT-8` | Native run with measured latency, archived. | blocked 2026-12-07 after research (section 9.21): Mimi codec runs natively on CPU (step 1); the 7B Moshi model needs a GPU path (`MDC`). Checked again 2026-12-26: unchanged |
| `OGEC-12` | Research: joint audio-video generation / lip sync (`OGEC-C8`). | PC / GPU only | `OGEC-9` | Sync offset measured on a joint model. | blocked 2026-12-07 after research (section 9.22): no allow-listed joint audio-video model fits; timestamps (`OGEC-3`) cover alignment of separate outputs. Checked again 2026-12-26: unchanged |
| `OGEC-13` | Efferent profile record writer: measured `steps_default`, `tau_vis`, decode tile, audio chunk size per component, stored through `NNS-6`. | `nxn.rs` (owned by `NNS`) | `NNS-6`, `OGEC-1b`, `OGEC-2`, `OGEC-4` | Round trip and refusal tests; a real profile for SD-Turbo. | done 2026-12-05: `.nxn` kind 7 + `ogec_profile.rs`, `nxn efferent` / `inspect-efferent`, real SD-Turbo profile (section 9.13) |
| `OGEC-14` | Desktop: preview decoder toggle, streaming audio playback, barge-in in the voice UI. | `claude-ui` | `OGEC-4`, `OGEC-5` | Desktop click-through run on the PC. | [x] Closed 2026-12-12 (partial-row review): Studio speech, barge-in and the Quick preview / Full quality toggle are built in the cloud. remaining work: PRC-30 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: partial 2026-12-07: everything is built in the cloud: Studio speech (engine, speed, Stop, barge-in, section 9.17) and Studio Image with the Quick preview / Full quality toggle (section 9.19); only the PC click-through (section 9.18) remains |

---

## 8. Security rules

| Id | Rule |
|---|---|
| `OGEC-SR-1` | No partial media leaves the server before the gate passes it. Preview pictures are gated one by one or held; streamed audio is made only from text that already passed the text gate (TTS) or from a gated prompt (music); each video keyframe passes the image gate. The locked child-safety rule (D10) applies to every chunk path. |
| `OGEC-SR-2` | Every chunk path has caps decided before allocation: picture side, latent side (`MAX_LATENT_SIDE`), tile range, frames, seconds of audio, chunk size (CWE-400). |
| `OGEC-SR-3` | Weights only from safetensors read through size-capped buffers (CWE-502); pickles go through the sandboxed converter. Opt-in licences (SD-Turbo, MusicGen) are fetched only with `--accept-licence`, never bundled. |
| `OGEC-SR-4` | Cancel frees buffers and stops workers; a cancelled stream never sends data generated after the cancel. |
| `OGEC-SR-5` | Provenance marks and the output registry apply to streamed outputs as to whole ones (the mark covers the joined output). |

---

## 9. Results

### 9.1 `OGEC-1`: full vs tiled vs tiny (TAESD) decoding (2026-12-01)

Run: [`2026-12-01_014503Z_runtime-ogec_70c4366`](../../HistoryTest/runs/2026-12-01_014503Z_runtime-ogec_70c4366/RUN.md)
(4 vCPU cloud container, native candle CPU). Same latents for every decoder: 5 public photos (3 COCO val2017, 2 HF
documentation images) encoded once with the `sd-vae-ft-mse` encoder. Each decode in its own process. "Working
memory" = peak RSS during the decode minus RSS after loading the weights. Means over the 5 photos.

| Side | Decoder | Time (s) | Working memory (MB) | PSNR vs photo (dB) | PSNR vs full decode (dB) |
|---|---|---|---|---|---|
| 512 | full KL VAE | 25.3 | 1475 | 27.04 | (reference) |
| 512 | tiled, 32-cell tiles, 8 overlap | 57.4 | 457 | 23.69 | 26.75 |
| 512 | TAESD tiny decoder | 2.7 | 336 | 24.25 | 25.46 |
| 768 | full KL VAE | 58.6 | 3270 | 29.04 | (reference) |
| 768 | tiled, 32 / 8 | 105.2 | 470 | 24.24 | 26.27 |
| 768 | tiled, 64 / 8 | 105.8 | 1481 | 26.35 | 31.38 |
| 768 | TAESD tiny decoder | 6.7 | 733 | 24.61 | 25.40 |

(At 512 px a 64-cell tile is the whole picture, so "tiled 64 / 8" equals the full decode there.)

What this says about the spec (claim `OGEC-C4`):

- **Tiling bounds memory**: 7x less working memory at 768 px with 32-cell tiles, and it stays near 460 MB whatever
  the picture size. That is what a small machine needs.
- **But it is not free**: 1.8x to 2.3x slower (overlaps are decoded twice) and 3 to 5 dB worse than the full
  decode against the photo, because the VAE's group normalisation and mid-block attention see only the tile.
  Larger tiles lose less (31 dB vs full with 64-cell tiles). `OGEC-1b` (shared group-norm statistics) is the fix to try.
- **The tiny decoder is the real "micro decoder"**: 9x to 11x faster than the full VAE and 4x to 4.5x less working
  memory, at 2.3 to 4.4 dB lower PSNR against the photo. Right for previews and streaming; not a replacement for the
  final picture.
- The full VAE decode is itself slow on this CPU (25 s at 512 px), so the decoder, not only the U-Net, matters for
  latency.

### 9.2 `OGEC-2`: per-patch convergence and patch freezing on SD-Turbo

Runs: [`2026-12-01_022748Z_runtime-ogec_37b67ad`](../../HistoryTest/runs/2026-12-01_022748Z_runtime-ogec_37b67ad/RUN.md)
(numbers) and [`2026-12-01_024614Z_runtime-ogec_37b67ad`](../../HistoryTest/runs/2026-12-01_024614Z_runtime-ogec_37b67ad/RUN.md)
(picture strips, visual review). Real SD-Turbo, native candle CPU, 512 px, 4 steps, 4 fixed prompts, one seed each,
patches of 2x2 latent cells (16 px, the patch size of a diffusion transformer). "Change" is the relative per-patch
change of the noise prediction from the previous step; frozen patches reuse their last prediction.

Median per-patch change, unfrozen runs:

| Step | Prompt 0 (fox) | 1 (fruit painting) | 2 (neon street) | 3 (mountain lake) |
|---|---|---|---|---|
| 1 | 0.086 | 0.069 | 0.123 | 0.077 |
| 2 | 0.182 | 0.160 | 0.203 | 0.155 |
| 3 | 0.254 | 0.244 | 0.228 | 0.223 |

Freezing at threshold `tau`:

| `tau` | Patch-steps reused (4 prompts) | PSNR vs unfrozen (dB) | What the pictures look like |
|---|---|---|---|
| 0.05 | 2 % to 25 % | 23.0 to 32.3 | Nearly identical to unfrozen. |
| 0.1 | 26 % to 55 % | 16.2 to 19.4 | Same composition, less contrast and fine texture. |
| 0.2 | 66 % to 74 % | 12.8 to 17.4 | Visibly softer and flatter, still coherent. |

What this says about the spec (claim `OGEC-C3`):

- **Patches do not "lock early" in a 4-step distilled sampler.** The prediction changes more at each later step,
  not less; almost all freezing happens after step 1. The spec's picture of flat skies freezing during steps 2-4
  is not what SD-Turbo does.
- **Reusing earlier predictions under-denoises detail rather than breaking pictures.** At `tau` 0.05 a token-skipping
  model could skip up to a quarter of patch-steps with little visible change; beyond that, detail and contrast go.
- **No time saved on a U-Net** (about 66 s per picture with or without freezing), as section 1 predicted. The reused
  share is an upper bound for a diffusion transformer.
- Next: repeat on a DiT (`OGEC-8`, blocked); the many-step repeat with a CLIP score is done in section 9.24. Earlier note: add a perceptual metric (CLIP score)
  because PSNR against the unfrozen picture punishes harmless shifts.

### 9.3 `OGEC-4`: streaming MusicGen audio while it generates

Runs: [`2026-12-01_031251Z_runtime-ogec_c843874`](../../HistoryTest/runs/2026-12-01_031251Z_runtime-ogec_c843874/RUN.md)
(measurement) and [`2026-12-01_031242Z_runtime-ogec_c843874`](../../HistoryTest/runs/2026-12-01_031242Z_runtime-ogec_c843874/RUN.md)
(`generate()` output byte-identical before and after the change). Real MusicGen small, native candle CPU, 8 s clips,
seed 42, two prompts. The same seed gives the same tokens in every run, so the SNR compares only the decoding.
Plans are in 20 ms codec frames: chunk / already-sent frames decoded again on the left / frames held back on the right.

| Plan | First audio (s) | Total (s) | SNR of joined stream vs one-shot decode (dB) |
|---|---|---|---|
| whole clip (before OGEC-4) | 70.4 to 75.5 | 70.4 to 75.5 | (reference) |
| 25 / 0 / 0 | 3.6 to 3.9 | 70.2 to 74.5 | 11.9 to 12.2 |
| 25 / 25 / 3 | 4.0 to 4.6 | 72.8 to 79.0 | 16.6 to 18.2 |
| 25 / 100 / 5 | 4.2 to 4.5 | 79.3 to 81.3 | 27.4 to 28.3 |
| 50 / 150 / 5 | 7.4 to 8.2 | 75.3 to 75.9 | 33.3 to 36.6 |

- **Streaming cuts the wait for the first sound about 18x** (75 s to about 4 s) at a cost of at most 8 % more total
  time. Chunk timestamps (sample offsets on the clip clock) were contiguous in every run.
- **The codec needs left context.** Decoding each chunk alone leaves boundary artefacts (12 dB); 2 to 3 s of
  already-sent frames decoded again brings the stream within 27 to 37 dB of the one-shot decode. Default chosen:
  25 / 100 / 5.
- **Cancel works at chunk granularity:** stopping after the first chunk returned at 3.3 to 3.5 s with no further work.
- **Spec claim `OGEC-C6` (first audio under 15 ms) is not met on CPU**: the first chunk needs about 28 decoder steps
  (the four-codebook delay plus the chunk), each about 130 ms here. On this machine MusicGen is about 9x slower than
  real time, so playback would still pause between chunks; continuous playback needs a faster machine (owner's PC
  run, later) or a smaller model.

### 9.4 `OGEC-3`: streamed music over HTTP with clip-clock timestamps

Run: [`2026-12-01_033838Z_runtime-ogec_af30849`](../../HistoryTest/runs/2026-12-01_033838Z_runtime-ogec_af30849/RUN.md),
15 of 15 checks passed against the release server with the real MusicGen small and the real text safety classifier.

- `POST /v1/nexus/audio/generate/stream` answers NDJSON: `start` (labelled `ai_generated`, gate result, no prompt),
  `chunk` lines (`seq`, `t_ms` on the clip clock, `sample_offset`, `pcm_base64`), then `done` with the stored,
  signed WAV record. Chunks were contiguous; the joined stream was 31.95 dB from the whole-clip route (same tokens).
- First chunk after 10.0 s for a 3 s clip, including about 6 s of loading MusicGen on the first request; the stream
  ended at 30.8 s.
- Gate and parameter refusals came back before any audio. Closing the connection after the first chunk of a 20 s
  clip freed the engine: the next request had its first chunk 9.0 s later instead of waiting about 3 minutes, and the
  abandoned clip stored nothing.

### 9.5 `OGEC-6`: native streaming text-to-speech (Parler-TTS tiny)

Measurement: [`2026-12-01_035954Z_runtime-ogec_b7a33ae`](../../HistoryTest/runs/2026-12-01_035954Z_runtime-ogec_b7a33ae/RUN.md); live HTTP:
[`2026-12-01_041128Z_runtime-ogec_90cd6b9`](../../HistoryTest/runs/2026-12-01_041128Z_runtime-ogec_90cd6b9/RUN.md) (19 of 19 checks). Three benign sentences, seed 42, 4 vCPU, CPU only.

| Plan (chunk:context:lookahead, DAC frames of 11.6 ms) | First audio | Total time | SNR vs whole clip | Whisper tiny WER (3 sentences) |
|---|---|---|---|---|
| whole clip | 31-48 s | 31-48 s (real-time factor 11.2-12.0) | - | 0.333, 0.25, 0.0 |
| 20:40:3 | 3.4-3.7 s | +39-42 % | 31.8-36.5 dB | 0.5, 0.25, 0.0 |
| 43:86:3 (HTTP default until OGEC-6b) | 6.0-6.8 s | +28-40 % | 36.7-40.5 dB | 0.833, 0.25, 0.0 |
| 86:86:5 | 11.1-12.6 s | +10-21 % | 49.4-56.4 dB | 0.333, 0.25, 0.0 |

- Streaming brings first audio from 31-48 s down to about 3.5 s, but generation runs about 12x slower than playback
  on this CPU (about 125 ms per decoder step), so playback pauses between chunks. Claim `OGEC-C6` (< 15 ms) is not
  met; the gap is the decoder step time, not the codec.
- Every streamed plan uses the same tokens as the whole clip; only the decode differs. Whisper tiny's transcript was
  the same except sentence 0 at 43:86:3, which shows how sensitive a tiny recogniser is to small decode changes.
- Cancel stops after the first chunk (32 decoder steps); over HTTP a disconnect freed the engine and stored nothing.
- Next: speed up the decoder step (cache handling, quantised weights), compare WER and speed with Piper on the owner's
  PC, then barge-in (`OGEC-5`).

### 9.6 `OGEC-6b`: faster native speech

Same seed and sentences as 9.5. Runs: [`2026-12-01_094709Z_runtime-ogec_eae11a7`](../../HistoryTest/runs/2026-12-01_094709Z_runtime-ogec_eae11a7/RUN.md),
[`2026-12-01_100038Z_runtime-ogec_e0162b9`](../../HistoryTest/runs/2026-12-01_100038Z_runtime-ogec_e0162b9/RUN.md), [`2026-12-01_103738Z_runtime-ogec_6496fdb`](../../HistoryTest/runs/2026-12-01_103738Z_runtime-ogec_6496fdb/RUN.md); live HTTP
[`2026-12-01_104409Z_runtime-ogec_aa4ae27`](../../HistoryTest/runs/2026-12-01_104409Z_runtime-ogec_aa4ae27/RUN.md) (19 of 19).

| Engine | Whole-clip real-time factor | First audio (20-frame chunks) | Whisper tiny WER |
|---|---|---|---|
| candle decoder, f32 (OGEC-6) | 11.2-12.0 | 3.3-3.7 s | 0.333, 0.25, 0.0 |
| `FastDecoder`, f32 (description attention once) | 9.8-10.2 | 2.8-3.0 s | same speech, byte-identical WAVs |
| `FastDecoder`, Q8_0 everywhere | step about 3x faster, but speech did not stop (ran to the 30 s cap) | 1.0 s | 1.17, 1.0, 0.33 (unusable) |
| `FastDecoder`, Q8_0 layers + f32 output heads (HTTP default) | 4.99-5.08 | 1.14-1.21 s | 0.0, 0.5, 0.0 |

- The decoder step is limited by reading weights from memory (about 450 MB of f32 per step), not by arithmetic:
  removing 1.3 G multiply-adds of repeated description attention per step gave only 1.1-1.2x, while 8-bit weights
  gave about 2x more.
- The output heads decide when speech ends; quantising them made one codebook end early and the others never end.
- Streaming context: 43:86:3 cost +77-87 % total time for the same SNR as 43:20:3 (+12-19 %, 40.8-48.5 dB): the
  codec's left receptive field is shorter than 20 frames. The HTTP plan is now 20:10:3 (first audio about 1.2 s,
  +17-22 %, 30.8-34.0 dB, the same range as the music stream's default).
- Still slower than real time on 4 vCPU; the Piper comparison on the owner's PC is section 9.8.

### 9.7 `OGEC-3` (text): token clock on streamed text

Run [`2026-12-01_104408Z_runtime-ogec_aa4ae27`](../../HistoryTest/runs/2026-12-01_104408Z_runtime-ogec_aa4ae27/RUN.md): on `/v1/chat/completions`, `/v1/completions`, `/api/chat` and
`/api/generate`, `"nexus_timestamps": true` stamps every streamed chunk with `nexus_clock` {seq, tokens, t_ms}; no
field without the flag; `seq` has no gaps, `tokens` and `t_ms` never go back, and the final token count equals
`eval_count`. Tokens are the step clock (`applied_at()` uses the same unit), so injections and text share one clock.

### 9.8 `OGEC-6`: native speech vs Piper on the owner's PC

Run [`2026-12-01_150926Z_ogec-tts-pc_0224562`](../../HistoryTest/runs/2026-12-01_150926Z_ogec-tts-pc_0224562/RUN.md)
(AMD Ryzen 9 5900X, 12 cores, Windows 11, CPU only, everything on A:). Same three sentences and seed as 9.5; Piper
1.8.0 with `ljspeech-medium` (MIT); every WAV scored by the same native Whisper tiny (`examples/ogec_wer.rs`).

| Engine | Model load | Synthesis, 3 s sentence | Real-time factor | First audio | Whisper tiny WER (3 sentences) |
|---|---|---|---|---|---|
| NEXUS Parler tiny, f32 | 1.8 s | 12-17 s whole clip | 4.1-5.8 | 1.5-1.9 s (20:10:3) | 0, 0, 0.375 |
| NEXUS Parler tiny, Q8 (HTTP default) | 2.8 s | 6.5-11.7 s whole clip | 2.5-4.3 | 0.9-1.0 s (20:10:3) | 0, 0.09, 0.25 |
| Piper CLI (process start + load + synthesis) | included | 1.2-2.8 s | 0.37-0.97 | = total (file written at the end) | 0, 0, 0.25 |
| Piper in process (loaded once) | 0.68 s | 67-142 ms | 0.021-0.044 | = total | same voice |

- Piper synthesises about 80-150 times faster than NEXUS Q8 once both are loaded. It is a non-autoregressive VITS
  model (one pass per sentence), while Parler samples 9 codebooks one 11.6 ms frame at a time.
- Intelligibility is comparable. Most of sentence 3's WER on every engine is the scorer counting "9.30" against
  "nine thirty"; NEXUS f32 also heard "Our" as "or".
- One Q8 streamed run (sentence 1, 20:10:3) took 21.7 s against 9.6-11.4 s for the others; single run, cause not
  investigated.
- Decision (auto-decided, recommended option): keep Piper as the preferred speech engine when it is installed (the
  routes already do this) and keep native Parler as the no-install fallback that runs inside NEXUS. A native
  non-autoregressive voice (a VITS / Piper-class model on candle) is the way to real time on CPU: `OGEC-6c`.

### 9.9 `OGEC-5`: barge-in

Harness `examples/ogec_barge_in.rs`: native Parler (Q8, plan 20:10:3) speaks a long answer into a `PlaybackQueue`
drained by a 20 ms playback tick; a simulated microphone feeds 20 ms pieces into the live VAD
(`speech_vad::StreamingVad`, threshold 0.5, 60 ms to confirm). The "person" is Parler's own voice with another
description, resampled to 16 kHz with a low noise floor, starting at a different moment in each of 20 trials. On the
confirmed start, `barge_in()` drops the queue and raises the engine's cancel flag.

| Run | Cancel | Speech start to silence | Engine freed after detection (median / p95 / max) |
|---|---|---|---|
| [`191646Z`](../../HistoryTest/runs/2026-12-01_191646Z_runtime-ogec_efb6a81/RUN.md) | chunk only (before OGEC-5) | 95-104 ms, median 100 ms | 1103 / 1629 / 1757 ms |
| [`191527Z`](../../HistoryTest/runs/2026-12-01_191527Z_runtime-ogec_efb6a81/RUN.md) | flag before every decoder step | 95-104 ms, median 100 ms | 486 / 959 / 1026 ms |
| [`192117Z`](../../HistoryTest/runs/2026-12-01_192117Z_runtime-ogec_5d8f232/RUN.md) | also before each codec decode (shipped) | 95-104 ms, median 100 ms | 446 / 1019 / 1487 ms |

- Silence: the time is the VAD's confirmation delay (30 ms frame, causal smoothing, 60 ms of speech); dropping the
  queue takes under 1 microsecond, so the next 20 ms tick is silent. Claim `OGEC-C9` ("halts on the next 20 ms tick")
  holds from the moment speech is confirmed; from the true voice onset it is about 100 ms.
- Engine: the per-step flag frees the engine about 2x sooner; what remains is the DAC decode of a chunk already
  running, which cannot be interrupted (up to about 1 s on 4 vCPU).
- Over HTTP the stream route now watches for the client closing the stream and raises the same flag: in the live
  test the next request's first chunk came after 1.3 s instead of 2.7 s
  ([`192308Z`](../../HistoryTest/runs/2026-12-01_192308Z_runtime-ogec_5d8f232/RUN.md), 19 of 19).
- Limits: the microphone must not hear the speaker (headphones or echo cancellation); an energy VAD cannot tell the
  person from our own voice on a loudspeaker. The realtime WebSocket channel (`UNX-D6`) is still a refusal; a client
  barges in by closing the stream and dropping its own queue (`OGEC-14` does this in the desktop).

### 9.10 `OGEC-1b`: lower-memory VAE decoding without losing quality

NEXUS now has its own SD VAE decoder (`ogec_vae.rs`, same weights as candle's). Two ideas were measured.

1. **Tiles with shared group-norm statistics** (`StatsSource`): statistics from the tiles themselves (`t<n>`), from
   a downscaled whole-image pass (`d<side>`), exact statistics recorded from a full pass (`oracle`), or exact
   statistics merged live across tile threads (`synced`). Only exact statistics help: `oracle` and `synced` reach
   53-62 dB vs the full decode, but `synced` needs every tile alive at once, so memory is at or above a full decode
   ([`203817Z`](../../HistoryTest/runs/2026-12-01_203817Z_runtime-ogec_125c731/RUN.md)). Approximate statistics
   (`d32`, `d48`) give 22-32 dB, no better than plain tiles.
2. **Banded decode (adopted)**: the whole image is decoded, but each 3x3 convolution runs in row bands of about
   64 MiB with a one-row halo; group-norm + SiLU before it, the 2x upsample and the residual add are applied per
   band, and bands are written into one output buffer. No full-size intermediate exists besides the input and the
   output of each layer. Output is identical (PSNR infinite) to candle's decode.

Final run [`221048Z`](../../HistoryTest/runs/2026-12-01_221048Z_runtime-ogec_f6a7b3b/RUN.md) (4 vCPU, 3 photos;
memory = peak RSS during decode minus RSS after load):

| Side | Decoder | Time | Decode memory | PSNR vs full |
|---|---|---|---|---|
| 512 px | candle full | 28.3-29.0 s | 1461-1478 MB | (reference) |
| 512 px | **NEXUS banded** | 31.8-32.6 s | 657 MB (-55%) | identical |
| 512 px | 32-cell tiles, overlap 8 | 65.5-66.8 s | 458-466 MB | 25.5-29.9 dB |
| 512 px | tiles + `d32` statistics | 71.9-78.6 s | 292-318 MB | 24.2-30.3 dB |
| 768 px | candle full | 60.9-63.1 s | 3260-3290 MB | (reference) |
| 768 px | **NEXUS banded** | 67.0-71.6 s | 1352-1353 MB (-59%) | identical |
| 768 px | 32-cell tiles, overlap 8 | 107.7-112.2 s | 461-473 MB | 25.7-29.0 dB |
| 768 px | tiles + `d32` statistics | 117.7-123.6 s | 333-353 MB | 21.8-28.3 dB |

- SD-Turbo uses the banded decoder by default (`NEXUS_SD_DECODE=full` restores candle's). A real 512 px SD-Turbo
  picture is byte-identical with both (PNG SHA-256 `47aa8f1d...`,
  [`224126Z`](../../HistoryTest/runs/2026-12-01_224126Z_runtime-ogec_f6a7b3b/RUN.md)).
- Claim check: "tiled above 35 dB at lower memory" is met in a different way: banded decode is exact (above any dB
  bar) at 55-59% less memory, 11-15% slower. Tiles stay the choice when memory must stay under about 0.5 GB, at
  25-30 dB.
- `tiny-preview` decode choice: wired 2026-12-07 (`NEXUS_SD_DECODE=tiny`, section 9.16).

### 9.11 `OGEC-7`: generator engines load on first use and are released when idle

`ogec_lazy.rs`: the image, music and speech engines already loaded on first use; now a loop every 10 s releases an
engine idle longer than `NEXUS_GEN_IDLE_SECS` (default 600 s), or idle at least 30 s while available memory is below
`NEXUS_GEN_FREE_FLOOR_MB` (default 1024). It only `try_lock`s generator slots (a busy one is skipped), drops engines
on a blocking thread and trims the heap. `GET /v1/nexus/generators` (token) shows loaded / idle / releases.

Run [`232648Z`](../../HistoryTest/runs/2026-12-01_232648Z_runtime-ogec_36bf007/RUN.md) (4 vCPU, idle timer 20 s, 17 of 17):

| Engine | First request (loads) | Second request | Resident while loaded | After release |
|---|---|---|---|---|
| (idle server, all three installed) | | | 613 MB | |
| Speech (Parler tiny, seeded stream) | 17.5 s | 13.9 s | 1768 MB | 678 MB after 27 s |
| Music (MusicGen small, 2 s) | 20.5 s | 14.4 s | 3076 MB | 682 MB after 23 s |
| Image (SD-Turbo, 64 px, 1 step) | 15.4 s | 3.8 s | 5761 MB | 662 MB after 29 s |

- `/health` answered in 3-6 ms at worst during every release (goal `OGEC-G4`, text sessions never wait).
- The memory-pressure rule alone released speech after 32 s, never before 30 s idle.
- Claim `OGEC-C1` ("0 bytes active RAM" idle): an idle modality costs nothing beyond the server itself (613 MB with
  the safety classifiers); the price is the reload, 1-12 s here (more on a cold disk: music took 82 s in the first
  run [`231734Z`](../../HistoryTest/runs/2026-12-01_231734Z_runtime-ogec_36bf007/RUN.md), which also found the status route open without the token,
  fixed).

### 9.12 `OGEC-9`: video loop that refines only what changed

`ogec_video.rs`: frame 0 is refined whole by SD-Turbo image-to-image (2 steps, strength 0.5, same seed every
frame). For each later frame: block motion between the previous and current source frame (16 px blocks, search
8 px, zero-motion bias), the previous output warped with it, and 32 px patches marked changed when the warped source
differs by more than 12 (of 255) or takes over 5% of its pixels from outside the frame. Only the 64-aligned box
around the changed patches (at least 256 px) is refined, from the source, and blended in with soft edges; above 60%
changed the frame becomes a keyframe. Harness: `examples/ogec_video_loop.rs`, `tests/real/runtime/ogec_video_measure.py`
(three 512 px, 8-frame clips made with ffmpeg from local photos; 4 vCPU).

| Clip | Predictable patches (claim `OGEC-C7`) | Per-frame fps | Loop fps | Pixels refined | Steadiness per-frame / loop |
|---|---|---|---|---|---|
| Still photo with noise | 100% | 0.015 | 0.115 (7.7x) | 12.5% (keyframe only) | 34.9 / exact dB |
| Pan, 8 px per frame | 97% | 0.015 | 0.035 (2.3x) | 38% | 19.6 / 29.7 dB |
| Object moving over a still photo | 90% | 0.015 | 0.039 (2.6x) | 34% | 21.6 / 20.4 dB |

Steadiness = PSNR between each output frame and the previous one moved by the source motion (higher = less flicker).
Runs: per-frame and first loop [`143229Z`](../../HistoryTest/runs/2026-12-05_143229Z_runtime-ogec_70d2fcb/RUN.md), second loop [`151035Z`](../../HistoryTest/runs/2026-12-05_151035Z_runtime-ogec_d4b3729/RUN.md), shipped loop [`152645Z`](../../HistoryTest/runs/2026-12-05_152645Z_runtime-ogec_b4050fc/RUN.md).

- `OGEC-C7` (> 85% of pixels predictable) holds on all three clips (90-100%). "Video at image cost" holds for still
  content (one image plus 30 ms per frame); with motion the loop costs 35-40% of per-frame generation.
- Visual review: the per-frame baseline flickers (each frame is a new painting); the loop keeps the style steady on
  still and panned content. Faults fixed during the runs: smeared content entering at the edge, junk from refining a
  mix of painted and raw pixels, and noise moving still blocks. Still open: a moving object leaves a trail of dragged
  pixels behind it, and entering content at the pan edge shows small colour seams. That is `OGEC-9b`.

### 9.13 `OGEC-13`: signed efferent profile for SD-Turbo

`nexus-runtime nxn efferent --component-dir <sd-turbo>` writes a signed `.nxn` with section kind 7 (32-byte record,
`ogec_profile.rs`) bound to the U-Net's SHA-256; `nxn inspect-efferent` verifies it. Values written for SD-Turbo:
1 step, patch freezing off (`OGEC-2` showed no saving on a U-Net), banded decode with 32 / 8 tiles as the
low-memory fallback, video loop error 12 and a 256 px minimum box. Run [`200129Z`](../../HistoryTest/runs/2026-12-05_200129Z_runtime-ogec_e8d0c2b/RUN.md): written, verified, and refused
when written twice, signed by an untrusted key, changed by one byte, or checked against another component. Unit test
flips every byte of a sample file and expects a refusal each time. Nothing applies the profile automatically yet.

### 9.14 `OGEC-6c`: native fast voice (VITS) with native pronunciation (2026-12-06)

`ogec_vits.rs` runs VITS trained on LJ Speech (`kakao-enterprise/vits-ljs`, MIT, 36 M parameters loaded; the 30 M
training-only posterior encoder is skipped) on candle: text encoder with relative attention, stochastic duration
predictor in reverse (rational-quadratic spline flows), four coupling flows, HiFi-GAN decoder. `ogec_g2p.rs` makes
the eSpeak-style IPA the model was trained on from the CMU Pronouncing Dictionary (BSD-2-Clause), so NEXUS does not
need eSpeak NG (GPL-3, an external program). Run [`210046Z`](../../HistoryTest/runs/2026-12-06_210046Z_runtime-ogec_5ffccd8/RUN.md), 4 vCPU, 6 fixed
sentences, Whisper tiny as the judge:

| Engine | Real-time factor | First audio | Whisper WER (mean) |
|---|---|---|---|
| VITS, whole clip | 0.39 | (whole clip) | 0.028 |
| VITS, streamed (first chunk 24 frames, doubling to 256, 13 frames context) | 0.50 | 354 ms | 0.028 |
| VITS, streamed with eSpeak NG phonemes (upper bound for the front end) | 0.55 | 375 ms | 0.028 |
| Parler-TTS tiny Q8, streamed (`OGEC-6b`) | 5.75 | 1175 ms | 0.228 (0.378 whole clip) |

- **Parity**: against the Hugging Face implementation with all noise 0, same length, max difference 7e-5, 81 dB SNR.
- **Decoder speed**: the HiFi-GAN decoder is 98 % of the work. candle's im2col convolution gave RTF 1.27; one
  matrix product per kernel tap gave 0.75; calling the `gemm` kernel directly with accumulation and in-place
  activations gave 0.40. PyTorch (oneDNN) does 0.23 on the same machine, so more tuning is possible.
- **Streaming is exact**: the decoder's receptive field is 13 frames; with that much context on both sides the joined
  stream is bit-identical to the whole clip (8 frames: 26 dB, 12 frames: 103 dB). Chunks double in size so the
  context costs about 30 % instead of 80 % with fixed small chunks.
- **Pronunciation**: the dictionary front end reaches the same WER as eSpeak NG on these sentences. One fix was needed:
  "there" was read without stress and Whisper heard "below their" for "hello there".
- **Wiring**: both speech routes choose VITS when it is installed and the request has no voice description; a
  description (or `engine: parler`) goes to Parler. VITS honours `speed` 0.5..=2, also on `/v1/audio/speech`.
  HTTP run [`210108Z`](../../HistoryTest/runs/2026-12-06_210108Z_runtime-ogec_5ffccd8/RUN.md): 16/16 VITS checks and the 19 Parler checks pass.
- Not measured yet: the owner's PC, and Piper vs VITS side by side (both are VITS-class; Piper's ONNX runtime is
  probably faster on the PC).

### 9.15 `OGEC-9b`: the trail behind moving objects (2026-12-06)

Two causes, found with a new model-free check (`ogec_video_loop proxy`: the "model" is a fixed, idempotent per-pixel
style, so every difference from the style of the source is a loop fault):

1. **Loop fault (fixed).** The edge of a moving object leaves thin strips of wrong pixels. They barely move a 32 px
   patch's mean error, so the patch was never refreshed and the strip stayed for good. Now a patch with more than
   1% of pixels off by more than 40 (largest channel) after warping counts as changed (`outlier_share`,
   `pixel_threshold`).
2. **Model side (open).** SD-Turbo paints each small refine box (256 px at strength 0.5) in a style of its own and
   puts traces of the object into the background beside it. Those boxes stay once the object has moved on, so the
   swept area looks like a patchwork. The loop cannot fix what the model paints.

Proxy, 16 frames, 512 px, min box 256 (mean PSNR vs the ideal, higher = fewer faults; run [`225241Z`](../../HistoryTest/runs/2026-12-06_225241Z_runtime-ogec_6c0d66c/RUN.md)):

| Clip | OGEC-9 loop | + outlier check | + settle pass (shipped) | + memory | + painted context |
|---|---|---|---|---|---|
| Still with noise | 31.0 | 31.0 | 31.0 | 31.0 | 31.0 |
| Pan | 44.1 | 44.1 | 44.1 | 44.1 | 44.0 |
| Moving object | 37.6 | 52.5 | 52.6 | 52.8 | 46.6 |

Pixels refined stay the same (6%, 35%, 30%), so the outlier check costs nothing here.

SD-Turbo, moving object, trail score = PSNR of the last frame in the area the object has left against SD-Turbo's
painting of the background alone (higher = less trail; run [`225301Z`](../../HistoryTest/runs/2026-12-06_225301Z_runtime-ogec_6c0d66c/RUN.md)):

| Clip | OGEC-9 loop | Outlier check | + settle (+ memory) | + painted context | Per-frame |
|---|---|---|---|---|---|
| 8 frames | 14.6 dB | 14.0 dB | 14.9 dB | | 24.2 dB |
| 16 frames | 13.8 dB | | 14.8 dB (far pixels 36% -> 27%) | 13.1 dB | |

- Settle pass (`settle_radius` 2): a patch refined beside the object is refined once more, in its own 256 px box that
  holds no changed patch, once nothing within 2 patches changes. A small gain; it fires only after the object has
  moved about 64 px away, so on 8 frames it barely runs. Kept on.
- Background memory (`memory`): pastes the last painting back when the same background is uncovered again. On these
  clips the object only uncovers background never seen before (restored about 1% of patches), so no gain. Off by
  default, opt-in.
- Painted context (`painted_context`): refine boxes cut from the current painting instead of the raw source. Worse
  (repainting a painting drifts further from the photo). Off by default, opt-in.
- Speed: loop 0.035-0.043 fps vs per-frame 0.014 fps on 512 px (2.5-3x), unchanged.
- Verdict: the loop no longer causes trails; the visible trail with SD-Turbo now comes from painting small boxes
  separately. Next ideas, to be measured before building: refine the swept area at lower strength, or bigger boxes
  only where an object has passed. The PC run on A: is still to do.
- Runs (8 frames): outlier check [`211809Z`](../../HistoryTest/runs/2026-12-06_211809Z_runtime-ogec_08ac318/RUN.md), OGEC-9 baseline [`213029Z`](../../HistoryTest/runs/2026-12-06_213029Z_runtime-ogec_08ac318/RUN.md), per-frame [`213417Z`](../../HistoryTest/runs/2026-12-06_213417Z_runtime-ogec_08ac318/RUN.md),
  outlier + settle + memory [`215433Z`](../../HistoryTest/runs/2026-12-06_215433Z_runtime-ogec_9c3bf8a/RUN.md). 16 frames: baseline [`221734Z`](../../HistoryTest/runs/2026-12-06_221734Z_runtime-ogec_bd267c8/RUN.md), outlier + settle + memory
  [`222403Z`](../../HistoryTest/runs/2026-12-06_222403Z_runtime-ogec_bd267c8/RUN.md), plus painted context [`223926Z`](../../HistoryTest/runs/2026-12-06_223926Z_runtime-ogec_12c8ddf/RUN.md).

**Model side, 2026-12-07.** Two ideas measured on the 16-frame moving-object clip (shipped loop settings; trail
score as above; steadiness = temporal PSNR, higher = less flicker; trail scores in run [`040226Z`](../../HistoryTest/runs/2026-12-07_040226Z_runtime-ogec_90d925d/RUN.md)):

| Refine boxes | Trail score | Far pixels | Steadiness | Pixels refined | fps | Run |
|---|---|---|---|---|---|---|
| 256 px, strength 0.5 (before) | 14.8 dB | 27% | 19.2 dB | 30% | 0.038 | [`222403Z`](../../HistoryTest/runs/2026-12-06_222403Z_runtime-ogec_bd267c8/RUN.md) |
| 256 px, strength 0.3 | 16.8 dB | 15% | 22.1 dB | 30% | 0.033 | [`032808Z`](../../HistoryTest/runs/2026-12-07_032808Z_runtime-ogec_90d925d/RUN.md) |
| **256 px, strength 0.2 (now the harness default)** | **17.6 dB** | **13%** | **23.2 dB** | 30% | 0.031 | [`035330Z`](../../HistoryTest/runs/2026-12-07_035330Z_runtime-ogec_90d925d/RUN.md) |
| 384 px, strength 0.5 | 17.2 dB | 13% | 22.3 dB | 59% | 0.020 | [`033915Z`](../../HistoryTest/runs/2026-12-07_033915Z_runtime-ogec_90d925d/RUN.md) |

- A lower strength on boxes (keyframes keep 0.5) keeps the photo's structure, so neighbouring boxes agree and the
  object no longer smears into the background. Same pixels refined; fps differences are run-to-run noise on a shared
  4 vCPU box. Bigger boxes help as much but double the work (close to per-frame cost), so they stay off.
- Still and pan clips at 0.2 (8 frames, run [`040242Z`](../../HistoryTest/runs/2026-12-07_040242Z_runtime-ogec_90d925d/RUN.md)): still unchanged (nothing refined after the keyframe); pan
  steadier, 29.7 -> 33.5 dB, and the junk at the entering edge is gone.
- Trade-off: refined parts look a little less painterly than the keyframe. Faint traces of the object remain at the
  start of its path. The strength belongs to the refine closure, so it is set in the harness
  (`OGEC_VIDEO_BOX_STRENGTH`, default min(strength, 0.2)); a server route would use the same rule.

### 9.16 `tiny-preview` decode choice for SD-Turbo (2026-12-07)

`NEXUS_SD_DECODE=tiny` makes SD-Turbo decode with the TAESD tiny decoder (`ogec_decode::TinyDecoder`, MIT, about
1.2 M parameters) instead of the banded full VAE. The decoder file is `taesd/taesd_decoder.safetensors` inside or next
to the SD-Turbo folder; if it is missing the engine refuses to load (`tiny-decoder-missing`) rather than fall back.
Image-to-image still encodes with the full VAE encoder.

| Measure (512 px, 4 vCPU) | Banded (default) | Tiny | Run |
|---|---|---|---|
| One image-to-image frame (2 steps) | 84.2 s | 47.3 s | [`063404Z`](../../HistoryTest/runs/2026-12-07_063404Z_runtime-ogec_2604da3/RUN.md) |
| PSNR vs banded output | (reference) | 27.3 dB | [`063404Z`](../../HistoryTest/runs/2026-12-07_063404Z_runtime-ogec_2604da3/RUN.md) |
| Video loop, moving object, 16 frames | 0.031 fps | 0.051 fps (1.65x) | [`063654Z`](../../HistoryTest/runs/2026-12-07_063654Z_runtime-ogec_2604da3/RUN.md) vs [`035330Z`](../../HistoryTest/runs/2026-12-07_035330Z_runtime-ogec_90d925d/RUN.md) |
| Trail score / steadiness | 17.6 dB / 23.2 dB | 17.3 dB / 22.6 dB | same |

- The decode is about 40% of a 512 px frame on CPU, so the tiny decoder nearly halves the time per frame; the loop
  output looks the same at a glance (slightly softer detail). Good for previews and the video loop; the default stays
  banded for final pictures. Unit tests [`064249Z`](../../HistoryTest/runs/2026-12-07_064249Z_runtime-ogec_2604da3/RUN.md).

### 9.17 `OGEC-14`: desktop speech controls (2026-12-07)

Studio (`claude-ui/src/views/Studio.tsx`) speech now offers **Fast voice (VITS)** (default, speed 0.5..=2) and
**Describe a voice (Parler)**; `speechStart` passes `engine` and `speed` through the TypeScript and Rust endpoint
tables. **Stop** cancels the runtime task and stops every playing or queued Web Audio buffer at once (the window side
of `OGEC-5`). **Stop when I start talking** (off by default) listens through the shell's consent-gated microphone
window while speech plays and stops it when `SpeechOnset` (`claude-ui/src/lib/bargeIn.ts`) sees about 120 ms of
level 4x above the learned noise floor. Typecheck, 23 UI tests (incl. onset detector: fires once on speech, not on
clicks, bursts, quiet rooms or invalid levels) and 13 Rust parity tests pass: run [`065300Z`](../../HistoryTest/runs/2026-12-07_065300Z_claude-ui_cc629db/RUN.md).

Not done: the preview decoder toggle (the desktop has no image page yet; the runtime switch is
`NEXUS_SD_DECODE=tiny`, section 9.16), and a real click-through (listed in 9.18).

### 9.18 PC checks for the later full local pass

The owner will run one full local PC pass of everything later (2026-12-07). OGEC items to check there, all on A::

| Check | How | Pass when |
|---|---|---|
| VITS voice (`OGEC-6c`) | `live_ogec_vits_speech.py` against the PC runtime; `ogec_vits_stream` timing | 16/16; RTF < 1, first audio under 1 s |
| Video loop (`OGEC-9`, `9b`) | `ogec_video_measure.py` (still, pan, action; default box strength 0.2), trail score | runs finish; trail score close to the cloud's 17.6 dB |
| Tiny-preview decode | same loop with `NEXUS_SD_DECODE=tiny` | about 1.6x faster than banded |
| Studio speech (`OGEC-14`) | click-through: Fast voice, speed 1.5, Parler with a description, Stop mid-sentence, barge-in with and without headphones | audio plays while streaming; Stop silences at once; speaking stops playback; mic indicator turns off |
| Idle release with VITS (`OGEC-7`) | leave the runtime idle past `NEXUS_GEN_IDLE_SECS` after speech | VITS slot released, memory drops |

**First PC pass, 2026-12-07** (Ryzen 9 5900X, CPU only, main `d4791e0d`; `HistoryTest/runs/2026-12-07_204400Z_runtime-ogec-pc_d4791e0`):

| Check | Result |
|---|---|
| VITS voice | **pass**: 16/16 live checks; RTF 0.30 whole, 0.43-0.65 streamed; first audio 0.24-0.31 s streamed (0.52-0.94 s whole); streamed audio identical to the whole clip |
| Idle release | **pass**: speech slot released after 38 s with a 30 s limit (check interval); working set 503 -> 297 MB. VITS shares the `speech-parler` slot |
| Video loop, tiny decode | **not run**: ffmpeg is not on PATH on the PC (nothing installed). Still to do in the later pass |
| Studio speech click-through | needs the owner (mic, headphones) |

The video loop no longer needs ffmpeg (2026-12-07): `ogec_video_measure.py` / `ogec_video_trail.py --backend numpy`
build the clips with numpy (`tests/real/runtime/_ogec_clips.py`, its own PNG reader gives the same pixels as Pillow;
JPEG photos need Pillow or a PNG copy). The cloud reference with the same backend is in section 9.19. For the later
pass, add one more check:

| Check | How | Pass when |
|---|---|---|
| Video loop, numpy clips | `ogec_video_measure.py --backend numpy` (action, 16 frames, 512 px, banded and `NEXUS_SD_DECODE=tiny`), `_ogec_clips.py bg` + `ogec_video_loop perframe` for the reference, `ogec_video_trail.py --backend numpy` | runs finish; trail scores close to the cloud's numpy-backend numbers (section 9.19); tiny faster than banded |
| Mimi codec frame by frame (`OGEC-11` step 1) | `fetch_models.py fetch mimi vits-ljs whisper-tiny`; `ogec_mimi_codec <mimi> <vits-ljs> <whisper-tiny> <out> 8 -- <4 sentences of section 9.21>` | stream real-time factor well under 1 (cloud: about 1.0 on 4 vCPU); WER no worse than the input |
| Studio image preview (`OGEC-14`) | click-through: Studio > Image, Quick preview, then "Full quality, same seed" | preview appears first and faster; the full picture matches the preview's layout |

### 9.19 OGEC-14 quick-preview images in the desktop (2026-12-07)

The preview toggle needed a desktop image page, so Studio got one.

- Runtime: `decode` on `POST /v1/nexus/image/generate` (`preview` | `full`, anything else 400 `decode-invalid`).
  `SdTurbo::generate_preview` runs the same sampler (same latents for the same seed) and decodes with TAESD, loaded
  on first use; a missing TAESD file is refused (`tiny-decoder-missing`) and the multi-step backend refuses previews
  (`preview-needs-sd-turbo`), never a silent fallback. The output record names `candle-sd-turbo-tiny-decode`; the
  same prompt gate, output gate, mark and stored output apply (`OGEC-SR-1`, `OGEC-SR-5`).
- Desktop: `POST /v1/nexus/tasks/image` (a desktop task, one chunk with the marked PNG), the `imageStart` action in
  both shells, and Studio's Image card (prompt, 256/384/512 px, Quick preview / Full quality, "Full quality, same
  seed", Stop).

| Measure (cloud, 4 vCPU, SD-Turbo 1 step, 512 px, warm) | Quick preview | Full quality |
|---|---|---|
| Whole request | 15.2 s | 49.0 s (3.2x slower) |
| PSNR against the full picture | 26.5 dB | - |

Evidence: `HistoryTest/runs/2026-12-07_211643Z_runtime-ogec_dc818f6` (7/7: preview, full, same seed repeatable,
speed, image-to-image preview, bad value 400, missing TAESD refused, Studio task route), UI
`2026-12-07_212141Z_claude-ui_dc818f6`, desktop core `2026-12-07_212144Z_claude-rust_dc818f6`. Still to do: the PC
click-through (section 9.18).

**Video loop without ffmpeg, cloud reference** (numpy clips, moving object, 16 frames, 512 px, box strength 0.2;
`HistoryTest/runs/2026-12-07_213528Z_runtime-ogec_dc818f6`):

| Decoder | Time for 16 frames | Trail score (swept area vs background painting) | Frame-to-frame PSNR |
|---|---|---|---|
| banded (default) | 455 s (0.035 fps) | 17.3 dB | 23.2 dB |
| tiny (`NEXUS_SD_DECODE=tiny`) | 254 s (0.063 fps, 1.79x) | 17.1 dB | 22.7 dB |

The numpy clips give the same trail score as the ffmpeg clips (17.3 vs 17.6 dB) and the same 1.7-1.8x gain from the
tiny decoder, so the PC can run this backend and compare with these numbers.

### 9.20 OGEC-10 research: one backbone driving the image generator (2026-12-07)

MetaQueries (Pan et al., arXiv 2504.06256, April 2025): a set of learnable queries is the interface between a frozen
multimodal LLM and a diffusion decoder; a connector maps the LLM's outputs for those queries to the decoder's
conditioning. Training needs only paired image-caption data and the standard diffusion loss, and the same setup can
be instruction-tuned for editing. What this means for NEXUS:

- Everything except training exists natively: a text LLM runtime that can return hidden states, SD-Turbo / SD 2.1
  whose U-Net takes a 77 x 1024 text conditioning, and LoRA training for text models (`NRT-9`).
- The missing part is a diffusion training loop (noise, U-Net forward and backward, the connector's gradient) on CPU.
  At SD-Turbo size one training step costs several U-Net passes; the paper trains on millions of pairs on GPUs.
- Decision: **blocked** on a native diffusion trainer and a GPU slot (`MDC` multi-device plan). Not worth a CPU-only
  attempt: the acceptance test (CLIP score not worse than the plain text encoder) cannot be met with a connector
  trained on a few thousand pairs. Re-open when the background trainer (`NT-03`) can run U-Net steps.

### 9.21 OGEC-11 research: full-duplex speech (Moshi / Mimi) natively (2026-12-07)

Kyutai's Moshi (code MIT / Apache-2.0, weights CC-BY-4.0) is a 7B temporal transformer plus a small depth
transformer over the Mimi codec (96 M parameters, 24 kHz, 12.5 frames per second, 80 ms frames, CC-BY-4.0). Kyutai
quotes 24 GB of GPU memory for the unquantised PyTorch model and about 200 ms practical latency on an L4 GPU.

Step 1 (built 2026-12-07): the Mimi codec natively on CPU, the part every full-duplex model needs (it hears and
speaks through it). `examples/ogec_mimi_codec.rs` runs candle's `mimi` module (no new crate; weights read as
size-capped safetensors, `fetch_models.py fetch mimi`) on VITS speech, whole and frame by frame.

| Measure (cloud, 4 vCPU, 4 VITS sentences of 1.8-3.2 s) | 8 codebooks (Moshi's setting) | 32 codebooks |
|---|---|---|
| Load | 0.4 s | 0.4 s |
| Whole encode + decode, real-time factor | 0.29-0.39 | 0.31-0.36 |
| Frame by frame (80 ms in, 80 ms out), real-time factor | 0.92-1.04 | 1.03-1.06 |
| Time per 80 ms frame, median / p95 | 74-84 / 80-93 ms | 82-86 / 87-93 ms |
| Whisper tiny WER: VITS input / after the codec (stream) | 0.13 / 0.08 mean | 0.13 / 0.06 mean |
| Stream vs whole decode | identical on the shortest sentence (124 dB), 15-28 dB on longer ones | 20-28 dB |

The codec keeps the speech intelligible (WER no worse than the input) and runs at real time frame by frame on 4 cloud
vCPUs, so on the owner's 12-core PC it should have about 3x headroom (a PC check, section 9.18). Streaming and whole
decoding drift apart on longer clips (the step path's transformer context and padding differ from the one-shot
path); intelligibility is the same. Evidence: `HistoryTest/runs/2026-12-07_213603Z_runtime-ogec_dc818f6`.

Moshi itself on CPU: every 80 ms frame needs one pass of the 7B temporal transformer plus the depth transformer over
8 codebooks. At Q8 that reads about 7 GB of weights per frame, so 12.5 frames per second needs about 90 GB/s of
memory bandwidth; at Q4 about 45 GB/s. The owner's PC (dual-channel DDR4) has roughly 40-50 GB/s peak and NEXUS
reaches about a fifth of the ceiling today (`runtime-methods`), so Moshi on CPU would run several times slower than
real time. Decision: the codec is native now; the 7B model waits for a GPU path (`MDC`) and stays **blocked** there.

### 9.22 OGEC-12 research: joint audio-video generation and lip sync (2026-12-07)

| Model | What | Licence | Size / need | Fit |
|---|---|---|---|---|
| MMAudio (2024) | sound for a given video | code MIT, **weights CC-BY-NC-4.0** | about 6 GB GPU memory (16-bit) | not on the licence allow-list (non-commercial) |
| Ovi (2025) | joint audio + video, 5 s 720 x 720 clips | not stated in the paper | 11B twin backbone (video branch from Wan2.2 5B) | GPU-only; licence must be checked before any fetch |
| Wav2Lip / LatentSync | lip sync after the fact | non-commercial / research terms | GPU | not joint; claim `OGEC-C8` needs a joint model |

Decision: **blocked**: no allow-listed joint model fits a CPU budget, and NEXUS's own video loop makes one 512 px
frame in about 30 s on CPU. What NEXUS can do today is the timestamp side of `OGEC-C8`: speech chunks and video
frames share the session clock (`OGEC-3`), so a player can align separately made speech and video; the sync offset of
such a pair is measurable once the video loop and the speech stream run in one session.

---

### 9.23 `OGEC-9c`: uncovered background from a look-ahead plate (2026-12-22)

The PC run of PRC-29 failed: with a large object (38% of its square opaque) the loop scored 13.1 dB in the area the
object had left, against 23.5 dB for per-frame, and showed a blurred box at the start of the path and a smear along
it. A like clip in the cloud (a painted park, a ball in a round mask) reproduced it: 15.3 dB and the same box.

Cause: uncovered background was painted in 256 px boxes at strength 0.2. That is too light to look like the rest of the
picture (hence "unpainted"), and each box has its own style. At a higher strength the boxes disagree more (9.15), so no
box setting fixes both.

Fix: when a changed patch shows background that is also visible in the last source frame of the current window
(`plate_window`, 8 frames), that frame is painted whole, once, at the full strength, and the patch takes that painting.
The paste is per pixel, with a soft edge around whatever the plate does not show, and it repairs patches that an earlier
box bled into. The camera's motion between the two frames is added up, so it works on pans too. Matching islands inside
an object that overlaps its own later position are dropped. Only the object still gets a box.

512 px, numpy clips, steps 2, strength 0.5, min box 256, same machine and session:

| Clip | Plate | Trail score | Far pixels | Steadiness | Pixels refined | Time |
|---|---|---|---|---|---|---|
| Large ball, 8 frames | off | 15.3 dB | 26% | 25.9 dB | 34% | 258 s |
| | **on** | **25.1 dB** | **2.4%** | 25.9 dB | 47% | 335 s |
| Earlier reference clip, 16 frames | off | 17.3 dB | 14% | 23.2 dB | 30% | 488 s |
| | **on** | **24.2 dB** | **2.2%** | 23.3 dB | 42% | 619 s |
| Pan, 8 frames | off | | | 33.4 dB | 38% | 279 s |
| | **on** | | | **37.5 dB** | 29% | **189 s** |
| Still with noise, 8 frames | on | | | 99.0 dB | 13% | 88 s |

- A whole frame took about 81 s here, so the loop with the plate is about 2x faster than per-frame on moving objects
  (estimated from the frame time: 8 or 16 whole frames) and 3.4x on the pan.
- On by default: a large quality gain for 27-30% more time on moving objects; pans gain on both. `OGEC_VIDEO_PLATE=0`
  turns it off.
- Limits: needs up to 8 frames of look-ahead (a live stream would lag by that much). The object itself is still
  painted lightly. Background uncovered only on a clip's last frame still comes from a box.
- Runs: [`092752Z`](../../HistoryTest/runs/2026-12-22_092752Z_runtime-ogec_3fd0f0e/RUN.md) (all rows, trail images, unit tests).

PC recheck (PRC-29, same clip and settings as the failed run, with this commit or later): run
`ogec_video_measure.py --backend numpy --side 512 --frames 8 --min-box 256 --clips action,pan --modes loop` (the plate is
on by default), then `ogec_video_trail.py` with the painted background from the failed run. Pass: swept area at least
21 dB with no visible box or smear. The pan loop should be faster than before (139.7 s and 213.3 s were the old PC
loop times on the moving object and the pan).

**PC recheck and the score's mask (2026-12-22).** On the PC the plate scored 20.39 dB (far pixels 6.0%) against 13.10 dB
with `--plate 0`, and the box and smear were gone by eye, but it missed the 21 dB bar. Part of the remaining error
sat on the ball itself: the score told object from background by a colour difference above 30, so ball pixels that
look like the background behind them counted as "left behind". `ogec_video_trail.py --mask alpha` (now the default)
uses the object's own alpha at its known position, the last position widened by 2 px; `--mask diff` is the earlier
rule. Cloud outputs rescored, plus a per-frame run of the ball clip (run [`101611Z`](../../HistoryTest/runs/2026-12-22_101611Z_runtime-ogec_34d7818/RUN.md)):

| Ball clip, 8 frames | Earlier mask | Corrected mask | Far pixels (corrected) | Time |
|---|---|---|---|---|
| Loop, plate off | 15.25 dB | 15.22 dB | 26.3% | 258 s |
| Loop, plate on | 25.14 dB | 26.87 dB | 1.6% | 335 s |
| Per-frame | 26.49 dB | 27.43 dB | 1.4% | 674 s |

The reference clip moves from 24.23 to 24.84 dB with the plate (17.31 dB without, unchanged). The plate is within
0.6 dB of per-frame at half the time, and steadier (25.9 vs 24.4 dB). Scores are compared only between runs with the
same mask.

**PRC-29 passed on the PC (2026-12-22)**, saved outputs rescored with the corrected mask (16,387 pixels): plate
26.19 dB (far pixels 1.3%), plate off 13.35 dB (33.5%), per-frame 28.09 dB (0.8%); the bar was 21 dB. The control with
the earlier mask reproduces 20.39, 13.10 and 23.53 dB. Box and smear are gone by eye. Cost on the PC: the moving-object
loop was about 41% slower with the plate (213.8 s vs 151.6 s; a rough time, builds were running alongside) and the pan
faster (133.1 s vs 220.7 s). Record [`101837Z`](../../HistoryTest/runs/2026-12-22_101837Z_runtime-ogec-pc_8a2dac6/RUN.md) (numbers as reported by the PC
pass, which keeps the raw logs).

### 9.24 `OGEC-8a`: what the many-step U-Net engine unblocked (2026-12-22)

`NRT-7` delivered Stable Diffusion 2.1-base with DDIM / UniPC, guidance and a step hook (a U-Net, noise prediction).
That is enough for two checks that were waiting, not for `OGEC-8` itself (flow-matching samplers and token skipping
need a diffusion transformer). Harness `examples/ogec_sd21_profile.rs`; 3 fixed prompts, 512 px, 4 vCPU cloud, CPU
only; run [`114936Z`](../../HistoryTest/runs/2026-12-22_114936Z_runtime-ogec_377cf20/RUN.md).

**Claim `OGEC-C2` (1-4 steps of a distilled model match many dense steps): holds on this set.** CLIP ViT-B/32
prompt-match score, mean of 3 pictures; every picture ranked its own prompt first in every set:

| Model | Steps | CLIP score | Time per picture |
|---|---|---|---|
| SD-Turbo | 1 | 0.327 | 52 s |
| SD-Turbo | 2 | 0.333 | 63 s |
| SD-Turbo | 4 | 0.322 | 85 s |
| SD 2.1-base, DDIM, guidance 7.5 | 20 | 0.335 | 361-388 s |

The few-step model matches the prompt as well as the 20-step model at 4-7x less time. Three prompts is a small set,
and CLIP score says nothing about fine detail; the pictures differ in style (sheet in the run).

**Claim `OGEC-C3` on a many-step sampler (patches lock early and can be frozen): no.** Per-patch change of the
prediction between steps (16 px patches, 20 DDIM steps):

- In the middle of the run (steps 4-12) 42-93% of patches change by under 5% per step, so there is a lot of
  step-to-step redundancy. In the last 3 steps every patch moves again (0% under 5%; the median change in the last
  step is 0.6).
- Freezing a patch for good once it is under the threshold breaks the picture: at 0.05, 84-85% of patch-steps are
  reused and the result is 16.9-21.3 dB from the unfrozen picture with blocky smears (CLIP 0.335 -> 0.313); at 0.1,
  14.2-15.8 dB (CLIP 0.281). A patch that is quiet now is not finished.
- No time is saved on a U-Net (357-391 s with or without freezing), as in `OGEC-2`.
- So the redundancy is real but must be re-checked every step. That is what the `NNS-7` step cache already does for
  the whole prediction (1.94x at 25.7 dB, Neuro-Synaptic plan 7.12). Not built here: nothing to keep under the
  benchmark rule. For a later DiT engine the lesson is: skip tokens per step with a refresh, never freeze them.

## 10. Coordination (agreed 2026-12-01)

- **Neuro-Synaptic thread (`NNS`)**: keeps `NNS-7` (U-Net block-feature caching between steps; its edits stay inside
  the U-Net forward), `NNS-11` (input-side video / audio delta reuse) and the `.nxn` parser (`NNS-6`). Hands
  "region-only recompute for inpainting" to this plan (part of `OGEC-2` / `OGEC-9`). Reserves the efferent profile
  record (section 6). If the U-Net forward needs a patch mask, the `NNS` thread adds the parameter.
- **Rubik's Cube thread (`RCR`)**: keeps the scheduler, mutation windows, inject and cancel. Offers
  `RunningRequest::cancel()` for barge-in. Text timestamps use `applied_at()` step counts, not wall-clock guesses.
- **Native runtime thread (`NRT`)**: keeps `NRT-7` (SD 1.5 / SDXL / FLUX engines and schedulers) and `NRT-8`
  (audio-in LLMs). Native TTS moved to this plan (`OGEC-6`). New OGEC code goes in `ogec_*.rs`; changes to
  `image_diffusion_candle.rs` stay small hooks; tell `NRT` before changing its public API or loading.
