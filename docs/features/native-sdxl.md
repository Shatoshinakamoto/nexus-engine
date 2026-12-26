# Native SDXL text-to-image (PRC-20)

Status: built 2026-12-12, **opt-in** (`NEXUS_SDXL=1`). Roadmap row PRC-20 in
[`../roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md`](../roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md). For 1,024 pixels in a
fraction of the time see [native Sana-Sprint](native-sana.md) (two steps, no negative prompt).

## 1. Overview

Stable Diffusion XL base 1.0 now runs natively in `nexus-runtime`. No Python, no diffusers and no outside worker
are needed. `candle-transformers` 0.11.1 cannot run SDXL exactly. Its U-Net has no `addition_embed_type = "text_time"`
path, so the pooled text embedding and the six size/crop ids never reach the model. NEXUS now owns that part.

What is new:

- **SDXL U-Net with the add-embedding.** The NEXUS-owned U-Net (`unet_deepcache.rs`, the SD 2 U-Net copy) gets
  `with_text_time` and `forward_pass_added`. They compute the sinusoidal projection of the time ids (256 each), join it
  with the pooled text embedding (1280), and pass the result through the 2816 -> 1280 MLP. That is added to the time
  embedding.
- **Both SDXL text encoders.** The pipeline concatenates the penultimate hidden states of CLIP ViT-L (768) and OpenCLIP
  bigG (1280) into a 2048-wide context. It also takes the pooled and projected output of the second encoder. bigG uses
  the exact (erf) GELU.
- **Euler discrete scheduler.** This is the scheduler SDXL ships with (deterministic, no churn). DDIM and UniPC are
  also available.
- **Streaming safetensors reader.** It reads one tensor at a time and turns half precision into f32. A 5 GB
  half-precision U-Net therefore never sits in memory twice (file bytes plus the f32 copy).
- **Low-memory mode.** It loads the text encoders, the U-Net and the VAE one after the other, so the peak is 10.5 GB
  instead of about 14 GB.
- **Opt-in image route backend.** With `NEXUS_SDXL=1`, `/v1/nexus/image/generate` sends plain text-to-image to SDXL.

## 2. How it works

```mermaid
flowchart LR
  P[prompt / negative] --> T1[CLIP ViT-L<br/>hidden_states -2]
  P --> T2[OpenCLIP bigG<br/>hidden_states -2 + pooled]
  T1 --> C[context 77 x 2048]
  T2 --> C
  T2 --> PO[pooled 1280 -> text_projection]
  S[size ids H,W,0,0,H,W] --> TP[sinusoidal 6 x 256]
  PO --> AE[add_embedding MLP 2816 -> 1280]
  TP --> AE
  AE --> U[NEXUS U-Net: time emb + add emb]
  C --> U
  N[seeded noise x init sigma] --> L[Euler / DDIM / UniPC loop<br/>classifier-free guidance]
  U --> L
  L --> V[VAE decode / 0.13025] --> PX[RGB8]
```

- `image_diffusion_sdxl.rs` holds the components (`SdxlText`, `SdxlUnet`, `SdxlVae`), the allow-listed config
  parsers (`unet_spec`, `sched_spec`, `clip_config`), `EulerDiscrete`, `conditioning`, `denoise`, `SdxlPipeline`
  (everything in memory), `generate_low_memory`, and the resident `ENGINE` used by the route.
- With no negative prompt, the negative conditioning is all zeros. diffusers does the same when
  `force_zeros_for_empty_prompt` is set (SDXL base sets it). A negative prompt you send is encoded normally.
- The size/crop ids default to diffusers' own defaults: original size = target size = the picture size, no crop.
- Both CLIP weight layouts load: `text_model.*` (SDXL base) and the flat names newer transformers releases save.
- **Speed (PRC-20 follow-up).** The SDXL U-Net and VAE are built inside `sd_blocks::fast::build_fast`, so their
  3x3 convolutions, attention and GEGLU use NEXUS's own CPU kernels in `sd_blocks/fast.rs` instead of candle's:
  - 3x3 convolution: im2col into a reused buffer and one matrix product per band, with the kernel re-laid once at
    load and the bias folded into the product (`FastConv2d`, `sd_blocks/conv.rs`). Since 2026-12-22 (`LTX-E32`) large
    planes are cut into bands of about 2 MiB that stay in one core's cache, one task per band: the same bits, less
    traffic to main memory. A test holds both forms bit-equal; SDXL's times below are from before that change.
  - Normalisation, SiLU, additions and upsampling run on all cores (`sd_blocks/par.rs`, `LTX-E32`), bit for bit
    candle's results.
  - Attention: reads queries, keys and values straight from the `[batch, tokens, heads*dim]` layout (no head
    copies), one task per (picture, 64 query rows); the softmax is vectorised through `pulp`'s runtime CPU dispatch
    (exp within 4e-7 relative of `f32::exp`; values below f32's normal range are 0).
  - GEGLU: one parallel pass with candle's own `erf`, bit-identical to candle (whose element-wise ops are single
    threaded).
  - The `gemm` crate (candle's matrix kernel) is built with its `x86-v4` feature, so AVX-512 kernels are picked at
    run time on CPUs that have them (AVX2 and older CPUs are unaffected).
  `NEXUS_SDXL_FAST_KERNELS=0` builds the U-Net and VAE with candle's kernels instead. Every other model is unchanged:
  blocks built outside `build_fast` keep candle's kernels (the SD 2 bit-identity test still passes).
- `image_produce.rs`: `Backend::Sdxl` is picked only when `NEXUS_SDXL=1`, an `sdxl*` folder is installed and the
  request is plain text-to-image (no starting picture, no adapters, no preview). Everything else keeps its backend.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Hostile weight files | Our own safetensors parser: dtype allow-list (F16/BF16/F32), checked shape x width = byte length, the tensors must tile the data section exactly with no gap or overlap, header <= 100 MiB, at most 100 000 tensors, symlinked files refused; no pickle, no mmap, no `unsafe` | CWE-502, CWE-119, CWE-190, CWE-59, CWE-400 |
| Model run inexactly | Every config value that builds the graph is allow-listed (block types, activations, embeddings, scheduler kind, betas, spacing, sigma options). Unknown features are refused, never ignored | CWE-20, CWE-754 |
| U-Net run without its conditioning | The add-embedding U-Net refuses a pass without `AddedCond` and checks the batch and widths; the SD 2 path refuses `AddedCond` | CWE-20 (fail closed) |
| Oversized requests | sides multiples of 64 in 64..=1024, steps 1..=100, guidance 1..=20 (NaN refused), prompt and negative <= 2000 characters, CLIP window 77; each refusal named | CWE-400, ASVS V5.1 |
| Surprise memory use | Off unless `NEXUS_SDXL` is exactly `1`; `NEXUS_SDXL_LOW_MEMORY=1` caps the peak at the largest component; one generation at a time (engine mutex) | CWE-400 |
| Harmful pictures | Same route order as every image backend: prompt gate (locked child-safety rule), refusal with no image classifier, output gate on the pixels, then provenance mark and storage | UNX-SEC-15, NIST SC-24 |
| Data leaks | Prompts are never logged; errors are fixed codes without paths | CWE-532, CWE-209 |
| Model supply chain | `sdxl-base` is pinned by Hub revision `462165984030d82259a11f4367a4eed129e94a7b` and SHA-256 per file in `scripts/real/models.lock.json`; CreativeML Open RAIL++-M is on the allow-list | CWE-494, NIST SI-7 |
| Integrity of outputs | The U-Net SHA-256 is computed while it streams and goes into the provenance mark | NIST SI-7, AU-10 |

## 4. How to use it

```
# 1. Fetch SDXL base 1.0 (6.9 GB, half precision; the U-Net file is 5.1 GB, so --allow-large).
python3 -I scripts/real/fetch_models.py fetch sdxl-base --allow-large --dest "$NEXUS_REAL_MODELS"
# 2. Put it under the runtime's models folder as a REAL directory named sdxl-base (symlinked folders and symlinked
#    weight files are refused), and install the image safety classifier (see real-media-production.md).
# 3. Turn the backend on and serve (16 GB machines: also NEXUS_SDXL_LOW_MEMORY=1).
NEXUS_SDXL=1 nexus-runtime serve --models-dir <models>
curl -s localhost:8080/v1/nexus/image/generate -H 'content-type: application/json' -d '{
  "task": "text-to-image", "prompt": "a red fox in the snow, photo",
  "width": 1024, "height": 1024, "steps": 30, "cfg_scale": 5, "sampler_name": "Euler", "seed": 42 }'
```

| Variable | Values | Default | Effect |
|---|---|---|---|
| `NEXUS_SDXL` | `1` / anything else | off | `1` lets the image route use an installed SDXL folder for plain text-to-image |
| `NEXUS_SDXL_LOW_MEMORY` | `1` / anything else | off | `1` loads one component at a time per request (peak ~10.5 GB, ~30 s more per request); otherwise the pipeline stays loaded (~14 GB) |
| `NEXUS_SDXL_FAST_KERNELS` | `0` / anything else | on | `0` builds the SDXL U-Net and VAE with candle's kernels (about 2x slower; for comparison or if a problem shows up) |

How samplers map: `DDIM` runs DDIM, names starting `UniPC` run UniPC, and every other name (or none) runs Euler.
`Euler a` also runs plain Euler, because the ancestral form adds random noise each step and would break seed
determinism. Default steps: 25. Default `cfg_scale`: 5.0.

From Rust:

```rust
use nexus_runtime::image_diffusion_sdxl::*;
let p = SdxlPipeline::load(dir)?;                          // or generate_low_memory(dir, &req)
let out = p.generate(&SdxlRequest { prompt, negative: "", width: 1024, height: 1024, steps: 30,
                                    guidance: 5.0, scheduler: SdxlScheduler::Euler, seed: 42 })?;
```

Speed tooling (test only): `sdxl_unet_profile <dir> [side=512] [batch=2] [reps=2] [spans=1] [vae=1] [turbo=1]` times one
guided U-Net pass (or, with `vae=1`, one VAE decode; with `turbo=1` and an SD-Turbo folder, whole SD-Turbo pictures)
and adds up every tracing span; `sdxl_kernel_bench [reps]`
compares candle and NEXUS kernels on SDXL shapes; `tests/real/runtime/sdxl_speed_bench.sh` runs the before/after set.

Parity tooling (test only): `cargo run --release -p nexus-runtime --example sdxl_probe -- <text|unet1|full|fullres>
<dir> <out.safetensors> [k=v ...]` dumps every stage. `tests/real/runtime/sdxl_ref.py compare` runs diffusers on
the same noise. `sdxl_ref.py make-tiny` builds a reduced-size random SDXL folder, so the whole pipeline can be
checked in seconds.

## 5. Dependencies

There is no new crate. The speed work adds `pulp` =0.22.3 as a direct dependency (already in the lockfile through
`gemm`) and turns on the `x86-v4` feature of `gemm` =0.19.0 and `pulp`; OSV.dev lists no advisory for either
version (checked 2026-12-12). `candle-core`, `candle-nn` and `candle-transformers` 0.11.1, `tokenizers`, `half` 2.7.1,
`sha2`, `hex` and `serde_json` are already pinned in the workspace lockfile. Their CVE status is as recorded in
[`../SECURITY-LOG.md`](../SECURITY-LOG.md). The reference tooling (scratch venv, not shipped) is torch 2.15.0+cpu,
diffusers 0.43.0 and transformers 5.27.1.

## 6. Limitations and known risks

- **CPU only, and still slower than PyTorch.** On the 4-core cloud box at 512 x 512, a guided U-Net pass takes
  9.2 s (18.3 s before the speed work; PyTorch 6.6 s) and the VAE decode 10.7 s (35.2 s before). The whole 20-step
  low-memory run takes 231 s (412 s before), against about 150 s for diffusers float32 on the same box. What is left
  is mostly the matrix kernel itself: `gemm` reaches ~450-500 GFLOP/s on these shapes, MKL ~550-650. 1024 x 1024 is
  about 4x the work per step (the PC check measures it).
- **SDXL does not use SD-Turbo's newest kernels yet.** Winograd convolution and the vectorised exponential
  (`LTX-E32`) are SD-Turbo's opt-in; giving them to SDXL needs its own picture check first.
- **Fast kernels change rounding order only.** Their results differ from candle's by float rounding (attention
  < 1e-6, convolution < 1e-4 on random data); the diffusers parity runs below pass with them on.
- **Memory.** The resident pipeline holds about 14 GB of f32 weights. Low-memory mode peaks at 10.5 GB (measured) and
  re-reads about 13 GB of weights per request.
- **Not built yet:** the SDXL refiner, SDXL-Turbo, LoRA on SDXL, image-to-image, inpainting, the TAESD-XL preview,
  NNS-7 step-cache and DeepCache plans for SDXL (the U-Net supports `Shallow` passes, but the SDXL loop does not plan
  them yet), and GPU.
- **Size conditioning** is fixed to diffusers' defaults; custom `original_size` / crop ids are not in the request yet.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| SDXL folder installed but SD 2 / SD-Turbo answers | Set `NEXUS_SDXL=1` exactly; the folder must be a real directory named `sdxl*` or `stable-diffusion-xl*` whose `unet/config.json` says `addition_embed_type: text_time`; requests with a starting picture, adapters or `decode: preview` never go to SDXL. |
| `generation-failed:...weights-too-large-or-not-a-file` | A weight file is a symlink or over its cap; copy or hard-link the files into a real folder. |
| `generation-failed:...unet-config-unsupported` | The U-Net config names a feature this graph does not have (e.g. a refiner `addition_time_embed_dim` mismatch, other block types); it is refused instead of run inexactly. |
| `size-unsupported:... 64 to 1024` | SDXL sides are multiples of 64 up to 1024. |
| Process killed while loading | Not enough RAM for the resident pipeline; set `NEXUS_SDXL_LOW_MEMORY=1`. |

## 8. Test evidence

- Speed work (PRC-20 follow-up): before/after timings, U-Net pass 18.3 -> 15.2 (AVX-512 gemm) -> 9.2 s, VAE decode
  35.2 -> 10.7 s, per-span totals for each:
  [`212819Z`](../../HistoryTest/runs/2026-12-12_212819Z_runtime-diffusion_d71c241/RUN.md). With every change in: reduced-size parity 9/9
  [`211513Z`](../../HistoryTest/runs/2026-12-12_211513Z_runtime-diffusion_d71c241/RUN.md) and real 512 x 512, 20
  steps, pixels max 1/255, PSNR 74 dB, NEXUS 231 s
  [`211533Z`](../../HistoryTest/runs/2026-12-12_211533Z_runtime-diffusion_d71c241/RUN.md) (U-Net-only step: 315 s,
  [`204532Z`](../../HistoryTest/runs/2026-12-12_204532Z_runtime-diffusion_1b1b77f/RUN.md)). Run `212805Z` is
  marked invalid (harness mistake, nothing timed).

- Unit tests (config allow-lists, Euler numbers vs diffusers, safetensors reader refusals, text_time U-Net refusals,
  SD 2 U-Net still bit-identical to candle, route limits), 24/24:
  [`2026-12-12_183729Z_runtime-diffusion_4885b55`](../../HistoryTest/runs/2026-12-12_183729Z_runtime-diffusion_4885b55/RUN.md).
- Reduced-size random SDXL, whole pipeline vs diffusers `StableDiffusionXLPipeline` float32 from the same noise, 3
  requests: latents within 1.9e-6 of range, pixels max 1/255:
  [`184150Z`](../../HistoryTest/runs/2026-12-12_184150Z_runtime-diffusion_4885b55/RUN.md).
- Real SDXL base, text encoders (2.6e-7 of range) and one guided U-Net pass at 512 x 512 (5.1e-7):
  [`184210Z`](../../HistoryTest/runs/2026-12-12_184210Z_runtime-diffusion_4885b55/RUN.md).
- Real SDXL base, 512 x 512, 20 Euler steps, cfg 5: latents 1.6e-4 of range, pixels max 1/255, PSNR 77 dB (both
  pictures archived): [`184306Z`](../../HistoryTest/runs/2026-12-12_184306Z_runtime-diffusion_4885b55/RUN.md).
- Live route with the safety gate, 7/7, route pixels identical to the probe:
  [`185229Z`](../../HistoryTest/runs/2026-12-12_185229Z_runtime-diffusion_4885b55/RUN.md).
- Open: PRC-20b, the 1024 x 1024 check on the owner's PC (CPU only).
