# Native multi-step diffusion (NRT-7)

*Added 2026-12-01 (thread "Build full native NEXUS runtime"). Code: `crates/nexus-runtime/src/image_diffusion_sd.rs`, backend choice in `image_produce.rs`. Unblocks `NNS-7` (step cache) and the OGEC samplers that need an ordinary many-step model.*

## 1. Overview

The runtime already made pictures natively with SD-Turbo, a model distilled for one to four steps with no guidance and no negative prompt. NRT-7 adds the ordinary Stable Diffusion 2 family (first SD 2.1-base, 512 x 512) run natively on `candle`, with:

- real noise schedulers, DDIM (eta 0) and UniPC, both deterministic;
- classifier-free guidance with a negative prompt;
- 1 to 100 steps;
- a per-step hook (`StepHook`) that sees `(step, t, latents, eps)` and may replace the noise prediction. The NNS-7 step cache and the OGEC samplers plug in here;
- a pre-step decision (`SkipHook`) that can skip a step's U-Net pass and reuse the previous prediction, so a step cache saves real compute.

No Ollama, llama.cpp or Python is involved.

## 2. How it works

```mermaid
flowchart LR
  R[POST /v1/nexus/image/generate] --> V[contract validation]
  V --> P{pick_backend}
  P -- "steps > 8, cfg_scale > 1, negative_prompt or sampler_name" --> M[SdPipeline SD 2.1-base]
  P -- otherwise, or image-to-image --> T[SD-Turbo]
  M --> G1[consent + prompt gate]
  T --> G1
  G1 --> GEN[generate] --> G2[output gate on pixels] --> PNG[mark, store, link consent]
```

- **Folder detection:** `find_sd2_multistep_dir` looks under the models folder for a sub-folder named `sd21*`, `sd2-*` or `stable-diffusion-2*` (symlinked folders are skipped). `is_sd2_multistep_folder` then needs:
  - the text encoder, U-Net and VAE weights;
  - the tokenizer and the configs;
  - a 1024-wide cross-attention U-Net (SD 2);
  - a scheduler that is not trailing-spaced (trailing is SD-Turbo).
- **Backend choice (`image_produce::pick_backend`):**
  - With both folders installed, a request goes to the multi-step model when it asks for something SD-Turbo cannot do: more than 8 steps, `cfg_scale` above 1, a `negative_prompt`, or a `sampler_name`. Otherwise it goes to SD-Turbo.
  - With only the multi-step folder, it serves every text-to-image request.
  - Image-to-image always stays on SD-Turbo.
- **Request mapping:**
  - `steps` defaults to 25 on the multi-step model (1 on SD-Turbo).
  - `cfg_scale` becomes the guidance, default 7.5.
  - `negative_prompt` is the negative prompt.
  - `sampler_name` `"DDIM"` runs DDIM. Every other name in the AUTOMATIC1111 list runs UniPC, because those two are the deterministic schedulers this backend has.
- **Pipeline:**
  1. The CLIP text encoder runs on the prompt and the negative prompt (a batch of 2 for guidance).
  2. Each step runs the U-Net once on the doubled latents and combines the two halves with the guidance scale.
  3. The step hook runs.
  4. The scheduler steps.
  5. The VAE decodes, and the picture becomes RGB8.
  - Starting noise comes from the same seeded generator SD-Turbo uses, so a seed fixes the picture.
- **GELU (QA-05, 2026-12-08):** the CLIP text encoder and the U-Net feed-forward use the exact (erf) GELU, as PyTorch, transformers and diffusers do. candle-transformers 0.11.1 uses a tanh approximation in both places; that alone moved pictures up to 120/255 per pixel from the diffusers reference (SSIM 0.989). The blocks are vendored in `crates/nexus-runtime/src/sd_blocks/` (copied from candle-transformers 0.11.1, MIT OR Apache-2.0, changes marked `NEXUS change`). With the fix NEXUS matches diffusers within 1/255 per pixel (SSIM 0.99999). Set `NEXUS_SD_GELU=tanh` to get the earlier pictures back; any other value keeps the exact GELU.
- **Provenance:** outputs are recorded as model `sd2-multistep`, backend `candle-sd2-multistep`, with the U-Net's SHA-256.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Hostile weight files | safetensors only, read with per-component size caps into memory (`VarBuilder::from_buffered_safetensors`); no pickle, no mmap, no `unsafe` | CWE-502, CWE-119 |
| Oversized or odd requests | steps 1..=100, guidance 1.0..=20.0 (NaN and infinities refused), sides multiples of 64 in 64..=768, prompt and negative prompt at most 2000 characters, CLIP window 77 tokens; each refusal named | CWE-20, CWE-400, ASVS V5.1 |
| Unknown scheduler configs | `prediction_type` and the scheduler come from allow-lists; anything else is refused at load (fail closed) | CWE-754 |
| Harmful pictures | the same order as SD-Turbo: consent check, prompt gate (locked child-safety rule), refusal when no image classifier is installed, output gate on the pixels, then mark and store | UNX-SEC-15, W5-F6, NIST SC-24 |
| Resource exhaustion | one generation at a time per backend (engine mutex); the pipeline loads on first use | CWE-400 |
| Data leaks | the prompt is never logged; a blocked picture is never stored or returned | CWE-532 |
| Weights from an NXDB partition (NXDB-41) | a component may be `<name>.nxdbp` (made by `nxdb safetensors import`; a safetensors file beside it wins). It is rebuilt in memory with the cap checked first, every chunk hash-checked and the whole file checked against the import SHA-256, so the bytes, the U-Net hash and the pixels equal the plain load; a damaged partition is refused (`nxdb-weights-invalid`) | NIST SI-7, CWE-400 |
| Latent-cache resume (NXDB-41-3) | `sd_resume::generate_with_cache` stores the latent before every `every`-th step in an NXDB generation cache and finishes a later run of the same request from the latest one (`SdPipeline::generate_resumed`, DDIM only: UniPC keeps a step history one latent does not carry, so it is refused with `resume-needs-ddim`). The cache key's model id covers the U-Net hash, adapters, scheduler, steps, size, guidance and negative-prompt hash; prompt and seed are key fields of their own, so a latent of another run is never found. A read-back latent is untrusted: NXDB checks the entry hash, the runtime checks dtype, shape, exact length and that every value is finite; a bad entry is ignored (the run starts from noise). Prompts are never logged; NXDB keeps only the prompt SHA-256 | CWE-20, NIST SI-7, CWE-532, CWE-400 |
| Model supply chain | the community mirror is pinned by Hub revision and SHA-256 in `scripts/real/models.lock.json` | CWE-494, NIST SI-7 |

## 4. How to use it

```
# 1. Fetch SD 2.1-base (about 2.6 GB, CreativeML Open RAIL++-M, on the allow-list).
python3 -I scripts/real/fetch_models.py fetch sd21-base --dest "$NEXUS_REAL_MODELS"
# 2. Put (or link) it under the runtime's models folder as a real directory named sd21-base,
#    and install the image safety classifier (see real-media-production.md); without it every image is refused.
# 3. Ask for a guided, multi-step picture.
curl -s localhost:8080/v1/nexus/image/generate -H 'content-type: application/json' -d '{
  "task": "text-to-image", "prompt": "an oil painting of a lighthouse at sunset",
  "negative_prompt": "blurry, low quality", "steps": 20, "cfg_scale": 7.5,
  "sampler_name": "DPM++ 2M Karras", "seed": 42 }'
```

From Rust:

```rust
let p = nexus_runtime::image_diffusion_sd::SdPipeline::load(dir)?;
let rgb = p.generate(&SdRequest { prompt, negative: "", width: 512, height: 512, steps: 20,
                                  guidance: 7.5, scheduler: SdScheduler::UniPc, seed: 1 })?;
```

`generate_with_hook` takes a `StepHook` to watch or replace each step's noise prediction.

`generate_with_hooks(req, skip, hook)` adds a pre-step decision for step caches (NNS-7):

- `skip` is a `SkipHook`, `FnMut(step, t) -> bool`, called before the U-Net of each step.
- When it returns `true`, the step runs no U-Net pass and reuses the previous step's guided noise prediction. That prediction then goes through `hook` as usual.
- Skipping step 0 is refused with `step-skip-without-previous`, because there is nothing to reuse.
- The result `SdOutput` carries the pixels and `skipped_steps`.

## 5. Dependencies

No new crate:

- `tracing` 0.1.44 is now named by `nexus-runtime` directly (for the spans in the vendored SD blocks); it was already in the lockfile through candle.
- `candle-core`, `candle-nn` and `candle-transformers` 0.11.1, and `tokenizers`, are already pinned in the workspace; see [`../SECURITY-LOG.md`](../SECURITY-LOG.md).
- `cargo audit` and OSV status are as recorded for those pins.

## 6. Limitations and known risks

- **CPU only.** At 512 x 512 a guided step takes about 23 s and an unguided step about 14 s on the cloud test box, so 20 steps take about 8 minutes.
- **Models:**
  - only the SD 2 family (1024-wide cross attention);
  - SD 1.5 is not on the licence allow-list (OpenRAIL-M);
  - SDXL is not exact in `candle` 0.11.1 (no add-embedding step); NEXUS runs it with its own U-Net instead, see [`native-sdxl.md`](native-sdxl.md) (PRC-20, 2026-12-12);
  - no LoRA yet.
- **Samplers:** only DDIM and UniPC. Euler ancestral uses a thread RNG in `candle` and is left out, so that a seed always gives the same picture.
- **Image-to-image and inpainting** stay on SD-Turbo.
- **Memory:** the pipeline stays in memory after first use (about 5 GB as f32), next to SD-Turbo if both were used.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `steps-out-of-range:1..=8` with 20 steps | No multi-step folder was found; check the folder name (`sd21-base`) is a real directory with `unet/config.json` (`cross_attention_dim` 1024). |
| A picture made before 2026-12-08 comes out slightly different for the same seed | Expected: the GELU fix changed pictures (max 120/255 on edges). Set `NEXUS_SD_GELU=tanh` to reproduce the old ones. |
| `guidance-out-of-range` | `cfg_scale` must be 1.0 to 20.0 for this backend (the contract allows up to 30 for outside workers). |
| `generation-failed:...weights-missing` | A component file is missing; run `fetch_models.py verify sd21-base`. |
| `content-blocked:...no-image-classifier-installed` | Install the image safety classifier; pictures are never returned unchecked. |

## 8. Test evidence

- NXDB-41 partition load: unit test `nxdb_partition_component_loads_the_same_bytes` + 65 image tests: [`HistoryTest/runs/2026-12-20_205249Z_runtime-nxdb41-sd_9319d80`](../../HistoryTest/runs/2026-12-20_205249Z_runtime-nxdb41-sd_9319d80/RUN.md). Real SD 2.1 pixel identity (PC-NXDB-41-1): `NEXUS_REAL_SD2_DIR=<sd21-base> cargo test --release -p nexus-runtime --test nxdb41_sd_partitions_real -- --nocapture` mirrors the folder as partitions and compares two requests byte for byte. Cloud run 2026-12-21 PASSED: 0 of 786,432 bytes differ (512x512 DDIM 20 steps) and 0 of 196,608 (256x256 UniPC 12 steps); partitions load in 10.4 s; generation time within 2 % (264 vs 269 s): [`HistoryTest/runs/2026-12-21_003903Z_runtime-nxdb41-sd-real_0b721be`](../../HistoryTest/runs/2026-12-21_003903Z_runtime-nxdb41-sd-real_0b721be/RUN.md). The first PC runs differed by a few hundred bytes, but the PC also differed between repeated plain draws from ONE load (no NXDB) and once hashed the plain U-Net file wrongly. The cloud repeat control (`sd21_same_request_repeat_control`, same request drawn 4 times from one load) is byte-identical with 4 threads and with 24 rayon threads, so the generator is bit-repeatable and the PC differences point to the PC's hardware: [`2026-12-21_012017Z_runtime-nxdb41-repeat_305d2c2`](../../HistoryTest/runs/2026-12-21_012017Z_runtime-nxdb41-repeat_305d2c2/RUN.md), [`2026-12-21_012443Z_runtime-nxdb41-repeat24_305d2c2`](../../HistoryTest/runs/2026-12-21_012443Z_runtime-nxdb41-repeat24_305d2c2/RUN.md). The pixel test now reports every case before its verdict and, when a case differs, draws the small case twice from the plain load: if those differ too it reports INCONCLUSIVE (machine not bit-repeatable) instead of blaming the partitions.

- Real SD 2.1-base, DDIM and UniPC, determinism, step hook, refusals and four 512 x 512 pictures: [`HistoryTest/runs/2026-12-01_100500Z_runtime-diffusion_ebd4065`](../../HistoryTest/runs/2026-12-01_100500Z_runtime-diffusion_ebd4065/RUN.md).
- Route wiring (backend choice, named limits, a real guided 12-step DDIM request through consent, prompt and output gates, mark and storage; 7 of 7 passed, 313 s for the render): [`HistoryTest/runs/2026-12-01_105434Z_runtime-diffusion_169dfa6`](../../HistoryTest/runs/2026-12-01_105434Z_runtime-diffusion_169dfa6/RUN.md).
- Pre-step skip hook (`SkipHook`) on real SD 2.1-base: no skip equals the plain path, a skipped step reuses the previous prediction, step 0 refused; plus 43 image library tests: [`HistoryTest/runs/2026-12-01_145739Z_runtime-diffusion_632b2e8`](../../HistoryTest/runs/2026-12-01_145739Z_runtime-diffusion_632b2e8/RUN.md).
- Reference match (QA-05): float64 reference, tanh-patched reference and the fixed NEXUS picture; NEXUS vs diffusers max 1/255, SSIM 0.99999: [`HistoryTest/runs/2026-12-08_035000Z_qa05-sd-drift_db478fd`](../../HistoryTest/runs/2026-12-08_035000Z_qa05-sd-drift_db478fd/RUN.md).
- NXDB-41-2 video and NXDB-41-3 latent resume (2026-12-21, cloud): `sd21_video_from_nxdb_partitions_is_frame_identical` renders a Text2Video-Zero clip (4 frames, 256x256, 12 steps) from the safetensors folder and from NXDB partitions: 0 differing bytes in every frame (175.7 vs 177.6 s). `sd21_latent_cache_resume_matches_recompute`: a 512x512 DDIM 20-step run stores 3 latents (216 KiB) in an NXDB `GenCache`; after reopening the cache a second run resumes from step 15 in 106.3 s vs 334.2 s for the full run (32 %), 0 differing bytes; a changed guidance or seed finds nothing: [`HistoryTest/runs/2026-12-21_100658Z_runtime-nxdb41-video-resume_d3b3a20`](../../HistoryTest/runs/2026-12-21_100658Z_runtime-nxdb41-video-resume_d3b3a20/RUN.md). Wan2.1 is not a native runtime model, so the video check uses the runtime's own video model.
