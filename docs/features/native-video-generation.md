# Native video generation (UNX-RUN-10 / UNX-API-09)

## 1. Overview

`POST /v1/nexus/video/generate` and `POST /v1/nexus/jobs/video` now render real clips on the computer, with no
worker process and no download at request time, whenever the SD 2.1 multi-step folder (`sd21-base`) is installed.
Three tasks are served: `text-to-video`, `image-to-video` and `image-text-to-video`. The clip is an animated GIF
with the provenance mark inside. Without the folder the honest refusal (`UNX-D6`) stands.

The audio half of the row (`text-to-audio`) was already native: MusicGen small through `audio_produce.rs`
(`/v1/nexus/audio/generate`, streamed since OGEC-3). Since 2026-12-08 the audio **job** (`POST /v1/nexus/jobs/audio`)
renders through the same code instead of refusing.

## 2. How it works

The method is **Text2Video-Zero** (Khachatryan et al., ICCV 2023), the training-free way to turn a text-to-image
model into a video generator; the reference implementation is diffusers' `TextToVideoZeroPipeline`.

```mermaid
flowchart LR
  P[prompt] --> E[CLIP text encoder]
  N[seeded noise] --> F1[frame 1: DDIM steps to t1, then to t0]
  F1 --> W[copy to frames 2..F, translate by k x motion]
  W --> R[noise forward t0 -> t1]
  F1 --> J
  R --> J[all frames: DDIM from t1 with cross-frame attention]
  E --> J
  J --> D[VAE decode each frame] --> G[pixel gate on every frame] --> GIF[GIF89a + mark] --> S[output store]
```

- **Cross-frame attention** (`sd_blocks/attention.rs`, marked "NEXUS change"): while a clip is denoised, every U-Net
  self-attention takes its keys and values from the first frame of its group, so the look stays the same. It is a
  thread-local switch set only around the video's own U-Net calls; pictures are unchanged.
- **Motion** follows diffusers' units: `12` (the default, `motion_bucket_id` 127) moves the frame by 12/512 of its
  width per frame. `motion_bucket_id` 0..255 scales it linearly (0 = still camera, 255 = about 24).
- **Step split**: the first frame runs alone for 2/50 of the steps (to t1) and 3/50 more (to t0), as diffusers'
  defaults t1 = 47, t0 = 44 of 50.
- **Image-to-video**: the client's picture (a digest-keyed upload, `UNX-API-14`) is the first frame; later frames
  start from the translated picture, all noised to the `strength` step with the same translated noise, and are
  denoised together with cross-frame attention. `image-to-video` has no words; `image-text-to-video` steers with the
  prompt.
- **GIF writer** (`video_zero::encode_gif`): a fixed 252-colour palette (6 x 7 x 6) with 4x4 ordered dithering,
  looping, delay from `fps`. The mark is inserted by `media_provenance` as an application extension `NEXUSMRK1.0`
  plus a comment "AI-generated video (EU AI Act Art. 50 mark)".

### Request fields (native backend)

| Field | Default | Native range | Notes |
|---|---|---|---|
| `task` | required | text-to-video, image-to-video, image-text-to-video | |
| `prompt` / `negative_prompt` | | schema limits | ignored words for image-to-video |
| `width`, `height` | 256 | 64..512, multiples of 64 | |
| `frames` | 8 | 2..16 (schema minimum 4) | and frames x latent area <= 16,384 |
| `steps` | 20 | 4..100 | DDIM, eta 0 |
| `cfg_scale` | 7.5 | 1..20 | |
| `fps` | 4 | 1..30 | GIF timing |
| `motion_bucket_id` | 127 | 0..255 | motion scale |
| `strength` | 0.35 | 0.05..1 | image-to-video only; above ~0.4 SD 2.1-base at 256 px drifts far from the picture (the diffusers img2img reference does the same) |
| `init_image_handle` | | 64-hex digest of an upload | PNG or JPEG |
| `consent_id` | | face-identity scope | required for an outside picture |
| `seed` | random | u64 | |

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Huge renders | backend limits before any work: frames, sides, latent budget, steps | CWE-400 |
| Bad numbers | range checks with named refusals | CWE-20 |
| Path tricks with the picture | read only through the upload store's digest name inside the media root; SHA-256 must equal the handle | CWE-22, NIST SI-7 |
| Animating a real person without consent | an outside picture needs a face-identity consent (same rule as image-to-image) | ms-face-identity-consent |
| Harmful content | prompt + negative gated; starting picture and every frame pass the image classifier; fails closed without one | W5-F6, locked child-safety rule |
| Undisclosed synthetic video | mark in the GIF + sidecar, output registry digest | EU AI Act Art. 50 |
| Leaks | fixed refusal strings; no prompt or pixels logged | CWE-209, CWE-532 |

## 4. How to use it

```bash
curl -s -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"task":"text-to-video","prompt":"a red sports car on a coastal road, photo","frames":8,"seed":7}' \
  http://127.0.0.1:11434/v1/nexus/video/generate | jq -r .video_base64 | base64 -d > car.gif
```

Image-to-video: `POST /v1/nexus/media/upload` with `content-type: image/png` (answer `sha256`), record a
face-identity consent (`POST /v1/nexus/media/consent`), then send `task: image-text-to-video`,
`init_image_handle: <sha256>`, `consent_id`, `strength`.

Jobs: `POST /v1/nexus/jobs/video` with the same fields (no consent field, so image-to-video jobs are refused by the
consent rule; use the direct route).

## 5. Dependencies

No new crate. gif =0.14.2 (already pinned for video input, OSV clean 2026-12-08), candle 0.11.1. Model: SD 2.1-base
(CreativeML Open RAIL++-M, on the allow-list), fetched with `scripts/real/fetch_models.py`.

## 6. Limitations and known risks

- CPU cost: 8 frames at 256x256 with 20 steps takes about 9 minutes on the 4-vCPU cloud box (the U-Net runs on a
  batch of 16). The PC pass measures it on 12 cores.
- SD 2.1-base at 256x256 is below its 512 training size; pictures are rougher than at 512, which the memory budget
  allows only for 2-4 frames.
- Text2Video-Zero gives camera-like motion and a consistent look, not learned object motion; a moving subject can
  drift or change between frames.
- The GIF palette is fixed (252 colours, dithered): fine gradients band.
- Image-to-video uses the VAE posterior sample, so the same seed repeats to within that sample's tiny spread.
- Image-to-video at 256 px drifts visibly from the picture even at strength 0.35 (strange shapes in the sky); the
  diffusers img2img reference does the same at these settings (CLIP cos to the picture 0.717 vs NEXUS 0.721). Use
  strength 0.2 (reference cos 0.88) to keep the picture closer, or 512 px with 2-4 frames.
- Audio jobs (`POST /v1/nexus/jobs/audio`) now render with the native MusicGen backend too; MusicGen small is
  cc-by-nc-4.0, so its fetch needs the owner's licence acceptance and the job-route audio render was not rerun in
  the cloud this time (the direct route was proven live on 2026-12-01, run `2026-12-01_033838Z_runtime-ogec_af30849`).

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| "the video/audio generation render needs a loaded backend" | no `sd21-base` folder | fetch it |
| 503 `no-image-classifier-installed` | safety classifiers missing | install them under `<models>/safety/` |
| 400 `video-too-large` | frames x size over the budget | fewer frames or 256x256 |
| 403 `consent-required` | image-to-video without consent | record a face-identity consent |
| 409 `init-handle-digest-mismatch` | the stored upload changed | upload again |

## 8. Test evidence

- `HistoryTest/runs/2026-12-08_074800Z_unx-run10-video-live_60e1fd3` - final live run, 11/12: car clip 8 frames
  256 px in 527 s (4 vCPU); CLIP own prompt 0.29-0.33 vs best decoy 0.16-0.19 on every frame of all three clips;
  32x32 change between neighbouring frames 34.0 vs 74.8 for two independent pictures, neighbour CLIP cos 0.936 vs
  0.754. VG-042 missed its guessed fixed margin; see the reference run.
- `HistoryTest/runs/2026-12-08_081155Z_unx-run10-i2v-reference_60e1fd3` - image-to-video first frame vs the diffusers
  img2img reference at the same settings: NEXUS 0.721, diffusers 0.717, unrelated 0.544 (pass).
- `HistoryTest/runs/2026-12-08_070320Z_unx-run10-video-live_60e1fd3` (partial, test bugs + strength 0.5) and
  `2026-12-08_064558Z_unx-run10-video-live_60e1fd3` (invalid, aborted: motion units bug) - kept for the record.
- Unit tests: the `unx-run10-unit` run linked from page 09 row `UNX-RUN-10`.
