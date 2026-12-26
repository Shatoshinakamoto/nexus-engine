# Native Sana-Sprint: 1,024-pixel pictures in two steps (`LTX-E31`)

Status: built 2026-12-26, **opt-in** (`NEXUS_SANA=1`). Plan and measurements before it was built:
[`../roadmap/LTX-CONCEPTS-PLAN.md`](../roadmap/LTX-CONCEPTS-PLAN.md), sections 4.5.1 to 4.5.3.

## 1. Overview

Sana-Sprint paints a 1,024-pixel picture in two steps. SD-Turbo, the runtime's standard picture model, was trained for
512 pixels and paints the same thing several times when it is asked for 1,024. Sana-Sprint also follows a prompt more
closely, because it reads it with a language model (Gemma 2 2B).

It is the runtime's first **diffusion transformer**: a transformer over the picture's pixels in place of a U-Net. No
Python and no other program is needed, and there is no new dependency.

@@RESULT@@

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
| Surprise memory use | Off unless `NEXUS_SANA` is exactly `1`; one picture at a time; an unused engine is released after the idle time (`NEXUS_GEN_IDLE_SECS`) | CWE-400 |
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
target/release/nexus-runtime` (22 checks; needs `sana-sprint-0.6b` and `vit-nsfw-image`).

## 5. Dependencies

No new crate and no new version. `candle-core` 0.11.1, `tokenizers`, `gemm` 0.19.0, `pulp` 0.22.3 and `rayon` 1.12.0 are
pinned in the lockfile; their advisory status is in [`../SECURITY-LOG.md`](../SECURITY-LOG.md). The reference environment
(never shipped) is torch 2.16.0, diffusers and transformers as named in the archived run.

Models: transformer and autoencoder are Apache-2.0 by their model card (NVIDIA and MIT, "SANA-Sprint",
arXiv:2503.09641); the text model is under the Gemma Terms of Use. NEXUS ships none of them.

## 6. Limitations and known risks

@@LIMITS@@

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| Another model paints although a Sana folder is installed | `NEXUS_SANA` must be exactly `1`; the folder must be a real directory named `sana*` with `transformer`, `vae`, `text_encoder` and `tokenizer`; requests with a negative prompt, a sampler, more than 4 steps, adapters or `decode: preview` go to the other models |
| `sana-config-unsupported` | The folder holds another Sana version than this engine implements |
| `text-encoder-is-not-gemma-2` | The `text_encoder` folder holds another model |
| `negative-prompt-unsupported-by-sana-backend` | Sana-Sprint has none. Describe what you want instead, or install SD 2 or SDXL |
| `size-unsupported` | Sides are multiples of 64 from 256 to 1,024 |

## 8. Test evidence

@@EVIDENCE@@
