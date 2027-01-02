# Native image editing and LoRA adapters (UNX-RUN-09 G3/G4)

## 1. Overview

The native image backend (SD 2.1-base, [`native-multistep-diffusion.md`](native-multistep-diffusion.md)) gains the
two page-07 tasks it was missing:

- **Instruction editing (G3)**: "make the car blue" applied to a picture, with the MIT-licensed
  InstructPix2Pix model (`timbrooks/instruct-pix2pix`), run natively in Rust (candle), no Python and no worker.
- **LoRA adapters (G4)**: a style or subject adapter (`.safetensors`, kohya/A1111 or diffusers/PEFT layout) merged
  into the U-Net and the CLIP text encoder when the engine loads.

Both are served on the existing `POST /v1/nexus/image/generate` route and go through the same consent, prompt gate,
pixel classifier, provenance mark (and optional C2PA manifest) as every other generated picture.

In NEXUS Desktop both are in Studio, for pictures that NEXUS made
([page](studio-gallery-and-schedules.md), 2026-12-26).

## 2. How it works

```mermaid
flowchart LR
  R[POST /v1/nexus/image/generate] --> V[contract validator + G4 planner]
  V -->|task instruction-editing| P[Pix2Pix engine: 8-channel SD1.5 U-Net, VAE mean of the picture, 3-way guidance]
  V -->|text-to-image + lora parts| L[resolve adapters in models/image-adapters]
  L --> M[SdPipeline::load_with_adapters: W' = W + w * alpha/rank * up @ down]
  P --> G[gates, mark, store]
  M --> G
```

**Instruction editing** (`crates/nexus-runtime/src/image_instruct_edit.rs`): the picture is encoded with the VAE
and its distribution **mean** is used unscaled (as diffusers does; `sd_blocks/vae_encoder.rs` exposes it). Each
DDIM step runs the U-Net three times (prompt+picture, picture only, nothing) and mixes
`eps = none + text_guidance * (full - picture) + image_guidance * (picture - none)`. Defaults: 20 steps, text
guidance 7.5, picture guidance 1.5 (`image_cfg_scale`, 1.0..=5.0; higher keeps more of the original). The model is
found as a folder named `instruct-pix2pix*` whose U-Net has 8 input channels.

**Adapters** (`crates/nexus-runtime/src/image_lora.rs`): every adapter key is mapped to the base weight it changes
(kohya `lora_unet_*`/`lora_te_*` with `lora_down`/`lora_up`/`alpha`; PEFT `unet.*`/`text_encoder.*` with
`lora_A`/`lora_B`, no alpha = scale 1). Linear and convolution layers are merged; the delta is
`weight * alpha / rank * up @ down`. One SD 2 pipeline stays loaded: a request with a different adapter set (names,
weights, file size and time) drops the loaded one first and loads the merged one, so two copies never sit in memory.

Request shape (adapters):

```json
{"task": "text-to-image", "model": "sd2.1-base", "prompt": "a lighthouse on a rocky coast, photo",
 "width": 512, "height": 512, "steps": 25, "seed": 5,
 "parts": [{"name": "my-style", "role": "lora", "fits_bases": ["sd2.1-base"], "weight": 0.8}]}
```

The answer adds `"adapters": [{"name", "sha256", "weight"}]`; the stored record's backend is
`candle-sd2-multistep-lora` and its model `sd2-multistep+lora`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Path traversal / link escape through an adapter name | names allow-listed (`^[a-z0-9][a-z0-9._-]{0,63}$`, no `..`), resolved only in `<models>/image-adapters/`, symlinks refused (regular files only) | CWE-22, CWE-59 |
| Code execution from model files | safetensors only, never pickle | CWE-502 |
| Memory/CPU exhaustion | adapter file cap 1 GiB, at most 8 adapters, rank cap 256, every shape checked before arithmetic; one SD 2 pipeline loaded at a time; edit steps/size limits | CWE-400, CWE-20 |
| Bad numbers | non-finite deltas and weights refused; weights 0..=2; picture guidance 1.0..=5.0 (NaN fails) | CWE-20 |
| Silent mis-render | an adapter that does not fit the base, has no LoRA layers, has layers of a kind this engine cannot apply (`adapter-layers-unsupported:`), or is asked for on a task/backend that cannot use it is refused by name (`part-does-not-fit-base:`, `adapters-need-multistep-text-to-image`, `part-role-not-served:`); control and upscaler parts are refused on a real render | CWE-20, honest refusal |
| Editing a real person's photo | an outside picture (`init_image_base64`) needs a face-identity consent; our own outputs (`init_output_id`) do not | NIST PT-2 |
| Harmful output | prompt gate before work, pixel classifier on the result, provenance mark; adapters do not bypass any gate | NIST SI-4 |
| Leaking internals | fixed refusal strings; only the allow-listed adapter name is echoed | CWE-209 |
| Provenance | each merged adapter's SHA-256 and weight are returned with the output | NIST SI-7 |

## 4. How to use it

1. Install the base: `python3 -I scripts/real/fetch_models.py sd21-base`; for editing also
   `python3 -I scripts/real/fetch_models.py instruct-pix2pix` (MIT, pinned revision `31519b5cb02a`).
2. Put adapters in `<models>/image-adapters/<name>.safetensors` (regular files; you are responsible for the
   adapter's licence).
3. Edit a picture (the runtime's own port, 11436 by default; the proxy does not serve this route):

```bash
curl -s -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  http://127.0.0.1:11436/v1/nexus/image/generate \
  -d '{"task":"instruction-editing","prompt":"make the car blue","init_output_id":"out_0123456789abcdef",
       "width":512,"height":512,"steps":20,"cfg_scale":7.5,"image_cfg_scale":1.5,"seed":42}'
```

4. Render with an adapter: send the request shape from section 2.

## 5. Dependencies

No new Rust crates: candle (workspace pin) runs both models; the VAE encoder is a vendored copy of candle's encoder
that exposes the distribution mean. Test tooling only (not shipped): torch 2.9.1, transformers 4.57.3, peft 0.22.0 and diffusers in a separate
virtualenv. OSV checked 2026-12-08: peft 0.22.0 clean; diffusers 0.35.2 (used by the earlier runs) has two HIGH
advisories (CVE-2026-45804, CVE-2026-44513, `trust_remote_code` bypass), so the venv now uses diffusers 0.38.0
(no advisories); the LoRA comparison gave identical numbers on it. The test tools never use custom pipelines or
remote code and read local folders offline.
Model: `timbrooks/instruct-pix2pix` revision `31519b5cb02a`, MIT.

## 6. Limitations and known risks

- CPU only in the cloud; a 256 px picture takes about 110 s on 4 vCPU (SD 2.1, 20 steps). The GPU path is a PC-pass
  item (GPU work follows `docs/security/gpu-safety-rules.md`).
- Loading a different adapter set reloads the whole pipeline (tens of seconds); keep one set per batch.
- InstructPix2Pix is trained at 256-512 px; large edits on big pictures lose detail.
- LoRA files only (LoCon conv layers included). DoRA, LyCORIS LoHa/LoKr, Tucker layers, SDXL text encoders and adapters for
  transformer models are not built; textual inversion, ControlNet and upscalers are not either. All of them are refused by
  name. Until 2026-12-26 a file with some usable layers and some of another kind was applied in part and nobody was told
  (`LTX-E15`).
- The adapter fit is decided from the file (shapes); a client's `fits_bases` claim only passes the planner.

## 7. Troubleshooting

| Refusal | Fix |
|---|---|
| `adapter-not-installed:<name>` | put `<name>.safetensors` in `<models>/image-adapters/` |
| `adapter-not-a-regular-file:<name>` | copy or hard-link the file instead of a symlink |
| `part-does-not-fit-base:<name>` | the adapter was made for another base (e.g. SD 1.5 or SDXL) or has no LoRA layers |
| `adapter-layers-unsupported:<name>:<n>-of-<all>:<kinds>` | `n` of the file's layers are of a kind this engine cannot apply (`dora`, `loha`, `lokr`, `tucker`, `sdxl-text`, `transformer`, `other`); use a plain LoRA export of the adapter |
| `adapter-invalid:<name>` | the file is damaged, or a scale value in it cannot be read |
| `adapters-need-multistep-text-to-image` | adapters work on text-to-image with the SD 2 multi-step backend only |
| `instruction-editing needs init_image_base64 or init_output_id` | send the picture to edit |
| `image-guidance-out-of-range:1.0..=5` | `image_cfg_scale` between 1 and 5 |

## 8. Test evidence

- Instruction editing vs diffusers from the same noise: max 1/255, SSIM 1.0, CLIP moves red -> blue:
  `HistoryTest/runs/2026-12-08_090645Z_unx-run09-instruct-live_a444fed` (5/5; first run
  `2026-12-08_090002Z_unx-run09-instruct-live_782d2e9` 4/5 was a test expectation bug).
- LoRA merge vs diffusers + peft from the same noise: max 1/255, SSIM 0.99996:
  `HistoryTest/runs/2026-12-08_092835Z_unx-run09-lora-reference_5599e20` (harness tries `092000Z`, invalid).
- Live LoRA route + measured CLIP quality score (6/6; mean CLIP 0.285, retrieval 6/6 at 256 px):
  `HistoryTest/runs/2026-12-08_095052Z_unx-run09-lora-live_2d35387`.
- Unit tests 22/22: `HistoryTest/runs/2026-12-08_094700Z_unx-run09-unit_2d35387`.
