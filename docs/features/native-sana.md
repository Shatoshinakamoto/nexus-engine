# Native Sana-Sprint: 1,024-pixel pictures in two steps (`LTX-E31`)

Status: built 2026-12-26, **opt-in** (`NEXUS_SANA=1`). Plan and measurements before it was built:
[`../roadmap/LTX-CONCEPTS-PLAN.md`](../roadmap/LTX-CONCEPTS-PLAN.md), sections 4.5.1 to 4.5.3.

## 1. Overview

Sana-Sprint paints a 1,024-pixel picture in two steps. SD-Turbo, the runtime's standard picture model, was trained for
512 pixels and paints the same thing several times when it is asked for 1,024. Sana-Sprint also follows a prompt more
closely, because it reads it with a language model (Gemma 2 2B).

It is the runtime's first **diffusion transformer**: a transformer over the picture's pixels in place of a U-Net. No
Python and no other program is needed, and there is no new dependency.

**Measured** on 4 processor cores (Xeon, 2.1 GHz, AVX-512 and AMX), 15 GiB, no graphics card, 2026-12-26, medians of three rounds after
loading. "Reference" is the authors' model in Hugging Face diffusers on PyTorch, on the same machine in the same hour:

| Part, seconds | Reference, 1,024 px | NEXUS, 1,024 px | Reference, 512 px | NEXUS, 512 px |
|---|---|---|---|---|
| Read the prompt | 3.2 | 0.9 | 1.6 | 0.8 |
| Two denoising steps | 8.7 | 9.4 | 2.9 | 2.9 |
| Decode | 28.5 | 15.9 | 8.1 | 4.4 |
| **Whole picture** | **40.4** | **26.2** | **12.6** | **8.1** |

The same machine was a third slower that day than on 22 December (the reference needed 27.6 s then), so the ratio is what
counts: a picture takes about two thirds of the reference's time. All of that is won in the decoder (1.7 to 1.8 times as
fast) and in reading the prompt. The denoising steps are as fast as PyTorch's at 512 pixels and take 10 to 30 % longer at
1,024.
The table's reference reads the prompt in `bf16`, as its authors ship it. An earlier session with exact text numbers gave the
same picture: 38.5 against 24.0 s at 1,024 pixels, 14.3 against 7.0 s at 512.

| Memory of its own, 1,024 px | GiB |
|---|---|
| Loaded and ready, after a picture | 5.9 |
| Highest while painting | 7.4 (6.3 at 512 px) |

**Same picture as the reference?** Fed with the same text states and the same noise, 290 of 3,145,728 colour values differ, by
1 of 255 (512 px: 556 of 786,432, by 1). The text model is the exception. NEXUS runs it in 8 bits (2.6 GiB instead of
4.9 in `bf16` or 9.7 exact), and that moves the details of a picture (32 dB apart at 1,024 px, 36 dB at 512 px), while subject
and composition stay. The authors' own setting, `bf16`, moves the picture of the exact model as well, a little less: 37 dB.

## 2. How it works

```mermaid
flowchart LR
  P[prompt] --> G[Gemma 2 2B<br/>on NEXUS's own text engine, 8-bit]
  I[fixed instruction,<br/>read once at load] --> G
  G --> S[states of up to 300 tokens]
  N[seeded noise<br/>32 channels, 1/32 of the side] --> T
  S --> T[transformer, 28 blocks:<br/>linear attention, text attention, gated convolution]
  T -->|1 to 4 steps, fresh noise between them| T
  T --> D[decoder: 32 times larger in 5 stages]
  D --> X[RGB8 picture]
```

| Part | File | What is special |
|---|---|---|
| Text | `image_diffusion_sana/text.rs` | The model was trained on prompts behind a fixed instruction of about 200 tokens. The instruction is read once at load and its state is kept, so a prompt costs only its own tokens |
| Transformer | `image_diffusion_sana/transformer.rs` | The cost of its attention grows with the number of pixels, not with the square of it. Guidance is a number the model reads, so a step is one pass and not two |
| Sampler | `image_diffusion_sana/sampler.rs` | TrigFlow: every step goes straight to a clean picture and adds noise again for the next one |
| Decoder | `image_diffusion_sana/decoder.rs` | One value stands for 32 x 32 pixels. The upsampling step and the convolution behind it are computed together with 9 of 16 products, because three quarters of the enlarged input repeat |
| Kernels | `sd_blocks/conv.rs`, `sd_blocks/planes.rs` | The data stays in planes and is worked on in bands that fit a core's cache |
| Text model files | `crates/nexus-ollama/src/arch.rs`, `compiler.rs` | Gemma 2 can now be read from Hugging Face files, for chat too. Before, only its GGUF form worked |

**One trap worth knowing.** Inside the decoder, values near -3,400 go through SiLU. The exact result is about 1e-35, and
the next convolution then computes with *subnormal* numbers, which a processor handles 10 times more slowly. The kernels
hold SiLU's exponent at 40: no result moves by more than a rounding step, and the last stage takes a fifth of the time.

**Which requests go to it.** With `NEXUS_SANA=1` and an installed folder, text-to-image requests that the model can
fulfil: sides from 256 to 1,024 in steps of 64, up to 4 steps, no negative prompt, no sampler name, no adapters, no
preview. Every other request goes to the model that serves it today. When Sana-Sprint is the only installed model, such a
request is refused with a reason.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Hostile weight files | The bounds-checked safetensors reader of the SDXL engine: allowed number formats, exact tiling, size caps, links refused, no pickle, no `unsafe`. Every tensor is asked for by name and exact shape, and a tensor that is left over refuses the model | CWE-502, CWE-119, CWE-190, CWE-59, CWE-754 |
| Another model than the code implements | Every config value that shapes the model is an allowed constant or range-checked. The text model must be Gemma 2 with the width the transformer reads | CWE-20, CWE-754 |
| Oversized requests | Sides up to 1,024, 1 to 4 steps, guidance 1 to 20 (not-a-number is refused), 2,000 characters, 300 tokens. Checked before any model work | CWE-400 |
| Surprise memory use | Off unless `NEXUS_SANA` is exactly `1`; the opt-in planner hook refuses a job that would not fit before loading (LTX-E33); one picture at a time; an unused engine is released after the idle time (`NEXUS_GEN_IDLE_SECS`) | CWE-400 |
| Harmful pictures | The same order as for every picture model: prompt check, refusal without an installed picture classifier, check of the finished pixels, provenance mark | NIST SC-24 |
| Data leaks | Prompts are never logged; errors are fixed codes without paths | CWE-532, CWE-209 |
| Model supply chain | Pinned by revision and SHA-256 per file in `scripts/real/models.lock.json` | CWE-494, NIST SI-7 |
| Integrity of outputs | The SHA-256 of the transformer file goes into the provenance mark | NIST SI-7, AU-10 |

The language model only reads the prompt. It writes nothing, calls nothing, and an instruction inside a prompt can change
nothing but the picture.

## 4. How to use it

```
# 1. Read and accept the terms of the text model (https://ai.google.dev/gemma/terms), then fetch the folder (7.7 GB).
python3 -I scripts/real/fetch_models.py fetch sana-sprint-0.6b --allow-large --accept-licence sana-sprint-0.6b \
    --dest "$NEXUS_REAL_MODELS"
# 2. Put it under the runtime's models folder as a real directory whose name starts with "sana" (links are refused),
#    and install the picture safety classifier (see real-media-production.md).
# 3. Turn it on and serve.
NEXUS_SANA=1 nexus-runtime serve --models-dir <models>
curl -s localhost:8080/v1/nexus/image/generate -H 'content-type: application/json' -d '{
  "task": "text-to-image", "prompt": "a small red boat on a calm lake at sunrise",
  "width": 1024, "height": 1024, "seed": 42 }'
```

| Field | Values | Default | Effect |
|---|---|---|---|
| `NEXUS_SANA` (environment) | `1` / anything else | off | `1` lets the image route use an installed Sana-Sprint folder |
| `steps` | 1 to 4 | 2 | More steps cost time in proportion; the authors recommend 2 |
| `cfg_scale` | 1.0 to 20.0 | 4.5 | How closely the picture follows the prompt. It costs no extra time |

Checks for developers (test only; the reference needs the environment of
[`../commands/ltx-e31-sana-step0.md`](../commands/ltx-e31-sana-step0.md)):

```
cargo build --release -p nexus-runtime --example sana_sprint_probe
target/release/examples/sana_sprint_probe paint <sana-folder> 1024 1024 2 7 0 3 boat.png   # seconds, memory, hash
python -I scripts/research/ltx_e31_sana_reference.py <sana-folder> reference.safetensors --size 512 --rounds 3
target/release/examples/sana_sprint_probe compare <sana-folder> reference.safetensors      # part by part
```

`paint` takes the folder, width, height, steps, seed, the number of a built-in prompt (0 to 3), how often to paint (1 to 9)
and, if you want the picture, a new PNG file. `compare` takes the folder and the reference file. Both print JSON lines and
leave with code 2 and a reason when something is refused.

| Option of the reference script | Values | Default | Effect |
|---|---|---|---|
| `MODEL`, `OUT` | folder, new file | required | the Sana-Sprint folder; the `.safetensors` file to write (an existing one is refused) |
| `--size` | `512`, `1024` | `512` | side of the picture |
| `--text-numbers` | `f32`, `bf16` | `f32` | numbers of the text model: exact (needs 11 GiB), or as its authors run it |
| `--rounds` | 1 to 9 | 1 | how often every part runs, so that a slow first call does not count as its time |

The engine through the real server: `NEXUS_REAL_MODELS=<models> python3 -I tests/real/production/live_media_sana.py
target/release/nexus-runtime` (25 checks; needs `sana-sprint-0.6b` and `vit-nsfw-image`).

## 5. Dependencies

No new crate and no new version. `candle-core` 0.11.1, `tokenizers`, `gemm` 0.19.0, `pulp` 0.22.3 and `rayon` 1.12.0 are
pinned in the lockfile; their advisory status is in [`../SECURITY-LOG.md`](../SECURITY-LOG.md). The reference environment
(never shipped) is torch 2.16.0, diffusers and transformers as named in the archived run.

Models: transformer and autoencoder are Apache-2.0 by their model card (NVIDIA and MIT, "SANA-Sprint",
arXiv:2503.09641); the text model is under the Gemma Terms of Use. NEXUS ships none of them.

## 6. Limitations and known risks

* **Loading takes 20 to 30 seconds** when the files are in the disk cache, and over a minute when they are not (7.7 GB are read). The
  first picture waits for it. `NEXUS_GEN_IDLE_SECS` sets how long an unused engine stays loaded.
* **About 8 GiB of free memory** are needed at 1,024 pixels. Nothing checks that by default. With `NEXUS_MEDIA_PLAN_HOOK=1` the
  [media job planner](media-job-planner.md) refuses a picture that would not fit before the model is loaded; it wants 11.2 GiB
  free for a first picture of 1,024 pixels, because it never plans with more than 70 % of the free memory.
* **No negative prompt, no picture-to-picture, no adapters, no preview decoder.** Such requests go to the other models.
* **Only the 0.6B model.** The 1.6B model and Sana with 20 steps have other sizes or another sampler and are refused.
* **The model was trained for 1,024 pixels.** Smaller sizes work; their quality was only looked at from 512 pixels up.
* **Not checked yet:** Windows, and processors without AVX-512 (`LTX-PC-5` in the plan).

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| Another model paints although a Sana folder is installed | `NEXUS_SANA` must be exactly `1`; the folder must be a real directory named `sana*` with `transformer`, `vae`, `text_encoder` and `tokenizer`; requests with a negative prompt, a sampler, more than 4 steps, adapters or `decode: preview` go to the other models |
| `sana-config-unsupported` | The folder holds another Sana version than this engine implements |
| `text-encoder-is-not-gemma-2` | The `text_encoder` folder holds another model |
| `negative-prompt-unsupported-by-sana-backend` | Sana-Sprint has none. Describe what you want instead, or install SD 2 or SDXL |
| `size-unsupported` | Sides are multiples of 64 from 256 to 1,024 |

## 8. Test evidence

[`2026-12-26_125700Z_runtime-ltx-sana_1c78f1d`](../../HistoryTest/runs/2026-12-26_125700Z_runtime-ltx-sana_1c78f1d/RUN.md): times and memory of both programs in turn, the comparison part by part, the server test (25 of 25), conversion before
and after, one chat before and after the word-list fix, and three pictures.

Tests that run with every `cargo test`: `image_diffusion_sana` (limits of every request field, configs of other models, files
with a missing, extra or wrongly shaped tensor, sampler, seeds), `sd_blocks` (every kernel against the tensor library or its
formula), `par_encode` (same bytes as one core), `gemma2_safetensors` (folder form equal to the GGUF form) and
`hf_sentencepiece_tokenizer` (word lists against Hugging Face's library).
