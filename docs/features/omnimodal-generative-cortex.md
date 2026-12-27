# Omnimodal generative cortex: tiled and tiny decoding, patch-convergence profiler, streaming music and speech, barge-in (OGEC-1 to OGEC-6)

*Added 2026-12-01. Plan: [`docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md`](../roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md).
Spec: [`omnimodal_generative_efferent_cortex_continuous_synthesis_specification.md`](../architecture/rubiks-cube-runtime/omnimodal_generative_efferent_cortex_continuous_synthesis_specification.md).*

## 1. Overview

The owner's OGEC spec asks for one resident model that drives light output heads for pictures, video, audio and
text, with few diffusion steps, skipped work on parts of the output that stopped changing, and small tiled decoders.
This page covers the first two measured pieces:

- **`OGEC-1`**: decoding Stable-Diffusion latents to pixels three ways: the full KL VAE, the same VAE over
  overlapping tiles (peak memory follows the tile, not the picture), and the TAESD tiny decoder (~1.2 M parameters),
  so a small machine can decode large pictures and stream cheap previews.
- **`OGEC-2`**: a per-patch convergence profiler for few-step samplers, which measures the spec's "lateral
  inhibition patch freezing" claim on real SD-Turbo runs before any kernel is built for it.
- **`OGEC-4`**: `MusicGen::generate_streaming` hands out audio in chunks while later frames are still being
  generated, with a sample-offset timestamp on each chunk and cancel between chunks. `generate()` is now the
  one-chunk case of the same code and its output is byte-identical to before.
- **`OGEC-3`**: every streamed chunk travels in an envelope with a timestamp on the clip clock (`ogec_output.rs`),
  and `POST /v1/nexus/audio/generate/stream` serves music as NDJSON while it is generated, through the same
  consent check, prompt gate, provenance mark and output registry as the whole-clip route.
- **`OGEC-6`**: a native text-to-speech engine that runs inside NEXUS (`ogec_tts.rs`, Parler-TTS tiny v1,
  Apache-2.0), streamed on `POST /v1/nexus/speech/generate/stream` and used by `POST /v1/audio/speech` when no Piper
  worker is installed, so speech no longer needs an external process.
- **`OGEC-6c`**: a fast native voice (`ogec_vits.rs`, VITS trained on LJ Speech, MIT) with native English
  pronunciation (`ogec_g2p.rs`, CMU Pronouncing Dictionary). About 0.4x real time on 4 vCPU, first audio about
  0.35 s, lower word error rate than Parler; the speech routes use it by default and keep Parler for requests
  that describe a voice.
- **`OGEC-5`**: barge-in. A live voice-activity detector (`speech_vad::StreamingVad`) fed in 20 ms pieces, a
  `PlaybackQueue` (`ogec_barge.rs`) whose `barge_in()` drops unplayed audio and raises the engine's cancel flag, and
  a cancel check before every Parler decoder step and codec decode. Over HTTP, closing the stream raises the flag.

## 2. How it works

```mermaid
flowchart LR
  L[latents 1x4xhxw] -->|full| V[KL VAE decoder] --> P[pixels]
  L -->|tiled| T[overlapping latent tiles] --> V2[KL VAE decoder per tile] --> B[feathered blend] --> P
  L -->|tiny| D[TAESD decoder] --> P
  U[SD-Turbo U-Net step i] -->|x, eps| H[PatchProfiler.on_step] -->|eps' with frozen patches reused| S[Euler step]
```

- `ogec_decode::decode_tiled(latents, TileSpec { tile, overlap }, decode)` walks tiles of `tile` latent cells with
  stride `tile - overlap`, decodes each with any decoder closure, and blends pixel tiles with linear ramps across the
  overlap. Only one tile's activations exist at a time.
- `ogec_decode::TinyDecoder` is the TAESD decoder written on candle (clamp, conv, 3x(3 blocks + upsample + conv),
  block, conv), reading `taesd_decoder.safetensors`.
- `SdTurbo::generate_with_step_hook` calls a hook after the U-Net at every step with `(i, x, eps)`; the hook may
  return a replacement `eps`. `ogec_sampler::PatchProfiler` records, per patch, the relative change of the
  prediction from the previous step, and when a threshold `tau` is set it freezes patches below it: they reuse their
  last computed prediction, which is what a token-skipping model would compute. `frozen_share()` is the fraction of
  patch-steps such a model could skip.

- `MusicGen::generate_streaming(prompt, seconds, seed, temperature, top_k, StreamPlan { chunk_frames, context_frames, lookahead_frames }, on_chunk)`:
  a 20 ms codec frame is complete three decoder steps after its first codebook (delay pattern). Every
  `chunk_frames` complete frames, EnCodec decodes them with `context_frames` already-sent frames on the left and
  `lookahead_frames` on the right, and only the new samples are emitted as an `AudioChunk { first_frame,
  sample_offset, samples, elapsed_ms, last }`. `on_chunk` returning `false` stops generation before the next step.

- The stream route runs the whole-clip checks first, sends a `start` line, then one `chunk` line per `AudioChunk`
  through a bounded channel (8 lines). A failed send (the client left) makes `on_chunk` return `false`, so
  generation stops at the next chunk and nothing is stored. A finished stream is stored and signed, then announced
  in the `done` line.

- `ParlerTts::generate_streaming(text, description, seed, temperature, max_seconds, plan, on_chunk)` follows candle's
  Parler-TTS loop step for step: a flan-t5-small encoder reads the voice description, the decoder reads the text as a
  prompt and samples 9 DAC codebooks, codebook k one step behind codebook k-1. Frame f is complete when every codebook
  holds f+1 tokens. Chunks are decoded by the DAC codec (512 samples per frame at 44.1 kHz) with left context and
  lookahead, like the music stream; the end is known only when every codebook emits its end token, so one frame is
  always held back for the final chunk that carries `last: true`.
- `ogec_speech.rs` runs the limits and the content gate on the text and on the description, then either returns a
  marked WAV (`/v1/audio/speech`, voice `default`, speed 1.0, `wav` only) or streams NDJSON with `STREAM_PLAN`
  20 / 10 / 3 frames (0.23 s chunks).
- `OGEC-6b` speed-up: NEXUS runs its own copy of the Parler decoder (`FastDecoder`) that projects the voice
  description to attention keys and values once per request instead of at every step (output bit-identical to
  candle's `generate`), and can hold the decoder's linear layers as 8-bit Q8_0 blocks (`Precision::Q8`; the 9
  output heads stay f32 because quantising them broke the end-of-speech decision). The HTTP routes use Q8.
- `OGEC-3` text part: with `"nexus_timestamps": true` on `/v1/chat/completions`, `/v1/completions`, `/api/chat` or
  `/api/generate` (streamed), every chunk carries `nexus_clock` = `{seq, tokens, t_ms}`. `tokens` is the number of
  generated tokens at that moment, the same unit as `nexus_injections_applied`, so injections line up with text.
  Without the flag the shapes are unchanged.

- `OGEC-5` barge-in: `StreamingVad::push(samples)` runs the batch detector's features (30 ms frames, 10 ms hop,
  band energy and spectral flatness) on live audio, with a noise floor from the last 3 s, causal smoothing and a
  confirmation length, and returns `SpeechStarted` / `SpeechStopped`. The playback side calls
  `PlaybackQueue::barge_in()` on `SpeechStarted`: the queue is emptied and the shared `AtomicBool` given to
  `ParlerTts::set_cancel_flag` is set; the engine checks it before each decoder step and before each chunk decode.
  `speech_stream` spawns a watcher on `Sender::closed()`, so a client that closes the stream stops the engine the
  same way.

- `OGEC-1b` banded decode: `ogec_vae::VaeDecoder` is a NEXUS copy of the SD VAE decoder. Each 3x3 convolution runs
  in row bands of about 64 MiB (`Conv3::forward_banded_res`, one-row halo); the group-norm + SiLU before it, the 2x
  nearest upsample and the residual add are applied per band, and bands are written into one buffer (`BandWriter`).
  Group-norm statistics come from the whole tensor, so the result equals candle's decode exactly.
  `decode_tiled_shared(latents, spec, StatsSource)` decodes tiles with statistics from the tiles (`t<n>`), a
  downscaled pass (`d<side>`), a full pass (`oracle`) or live-merged tile threads (`synced`, a barrier per norm
  layer). `SdTurbo` uses the banded decoder unless `NEXUS_SD_DECODE=full`; img2img encoding still loads candle's
  autoencoder, lazily.

- `OGEC-7` release: `ogec_lazy::UseClock` records when each generator slot was last used (`touch_guard` at the start
  and end of every request); `run_loop` every 10 s calls `release_pass`, which `try_lock`s each slot and empties it
  when `ReleasePolicy::should_release(idle, available memory)` says so, then trims the heap. The next request loads
  the engine again. Since 2026-12-26 SDXL and InstructPix2Pix are slots too (`image-sdxl`, `image-instruct-pix2pix`);
  before, they stayed loaded until the runtime stopped. The job planner uses the same pass to make room for a picture
  (`LTX-E6`, [planner](media-job-planner.md), section 2m).
- `OGEC-9` video loop: `ogec_video::run_loop(source, spec, refine)` refines frame 0 whole, then per frame
  estimates block motion on the source (`estimate_motion`, zero-motion bias), warps the previous output (`warp`),
  marks changed patches (`changed_patches`: warp error or content from outside the frame), refines only the aligned
  box around them from the source (`refine_box`, at least `min_box`) and blends it in with soft edges. `refine` is
  any image-to-image closure (SD-Turbo in the harness).
  `OGEC-9b` adds: an outlier check (a patch with more than `outlier_share` = 1% of pixels off by more than
  `pixel_threshold` = 40 counts as changed, so thin strips at a moving object's edges are refreshed); a settle pass
  (`settle_radius` = 2: patches refined beside motion are refined once more in a separate box free of changed
  patches once the motion has moved on, at most one extra box per frame); and two opt-in options that did not
  measure better, `memory` (paste back remembered background) and `painted_context` (cut refine boxes from the
  painting). `ogec_video_loop proxy` checks the loop without a model. The harness refines boxes smaller than the
  frame at strength 0.2 (`OGEC_VIDEO_BOX_STRENGTH`; keyframes keep the requested strength), which keeps neighbouring
  boxes consistent.
  `OGEC-9c` adds the look-ahead plate (`plate_window`, default 8 frames, 0 = off, at most 64; `OGEC_VIDEO_PLATE` and
  `--plate` in the harness): when an object uncovers background, or a pan brings new content in, the last source
  frame of the current window is painted whole, once, and every uncovered pixel that is visible there takes that
  painting. Pixels are matched on the source (within 20 levels, after the camera motion), so the object itself never
  does; only the object still gets a box. A live stream would be delayed by the window.
- `OGEC-13` efferent profile: `ogec_profile::EfferentProfile` (steps, freeze threshold, decode mode and tiles,
  video threshold and box, audio chunk) is encoded as a 32-byte record and stored in a signed `.nxn` file as section
  kind 7 (`nxn::build_efferent` / `parse_efferent`), bound to the component's SHA-256. CLI: `nxn efferent`,
  `nxn inspect-efferent` ([command page](../commands/nxn.md)).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Malicious weight file (code execution) | safetensors only, loaded from a size-capped in-memory buffer; no pickle, no mmap | CWE-502, CWE-400, NIST SI-10 |
| Oversized inputs exhausting memory | `MAX_TINY_DECODER_BYTES`, `MAX_LATENT_SIDE`, `TileSpec::validate` (tile 8..=256, overlap < tile/2), checked multiplications | CWE-400, CWE-190, NIST SC-5 |
| Malformed tensors from a hook | replacement predictions of another shape are refused (`step-hook-shape`); profiler checks shape per step | CWE-20 |
| Bypassing the content gate with previews | rule `OGEC-SR-1`: no preview or partial output leaves the server before the gate passes it; the step hook and tiny decoder are not exposed over HTTP | plan section 8 |
| Unbounded streaming state | `StreamPlan::validate`: chunk 0 or 5..=500 frames, context and lookahead at most 250 frames; clip 1..=30 s as before | CWE-400, CWE-20 |
| Streamed audio bypassing the gate or the mark | prompt gate, consent and limits run before the first byte; the `start` line labels the stream `ai_generated`; the finished clip is stored, signed and announced; a cancelled stream stores nothing. Raw PCM chunks carry no embedded mark (accepted risk, SECURITY-LOG) | OGEC-SR-1, OGEC-SR-5, EU AI Act Art. 50 |
| Speech that bypasses the gate | the text and the voice description each pass the content gate (locked child-safety rule) before the engine starts; limits first (text 1..=600 chars, description <=300, temperature 0..=2, 1..=30 s), token counts capped again | OGEC-SR-1, UNX-SEC-15, CWE-20, CWE-400 |
| Voice cloning without consent | the native engine takes no reference audio, only a text description of a voice; cloning keeps its consent rules | UNX-SEC-18 |
| Client disconnect leaving work running | the failed send cancels generation at the next chunk; a watcher on the closed stream raises the engine's cancel flag, checked before every decoder step and codec decode (next request's first chunk 1.3 s instead of 2.7 s, measured) | OGEC-SR-4, CWE-400, NIST SC-5 |
| Barge-in queue growing without bound | `PlaybackQueue` has a sample cap and refuses pushes after a barge-in; `StreamingVad` keeps one frame and 3 s of energies | CWE-400 |
| Race between the barge-in thread and the engine | one `AtomicBool` with release / acquire ordering; the engine only reads it; each run installs its own flag, so a stale flag never stops a later request | CWE-362 |
| Huge latents or a hostile VAE file in the banded / shared decoders | VAE file capped at 1 GiB and safetensors only; latents side capped (`MAX_LATENT_SIDE`); `StatsSource::validate` (refine 0..=3, side 8..=128, at most 256 synced tiles); band height derived from a fixed 64 MiB budget with checked sizes | CWE-400, CWE-20, CWE-502 |
| Synced tile threads hanging after one fails | `SyncHub::abort` wakes every waiting thread with an error; all threads are joined before returning | CWE-833, CWE-400 |
| Idle generator engines holding gigabytes forever | `ogec_lazy` releases an engine after `NEXUS_GEN_IDLE_SECS` (default 600 s) or, when available memory is under `NEXUS_GEN_FREE_FLOOR_MB` (default 1024), after 30 s idle; heap pages are returned to the OS | CWE-400, NIST SC-5 |
| Release loop stalling requests or text sessions | only `try_lock` on generator slots (busy = in use, skipped); engines dropped on a blocking thread; text model locks never touched | OGEC-G4, CWE-833 |
| A request seeing a half-released engine | the slot is emptied while its own mutex is held | CWE-362 |
| Generator status leaking machine details | `GET /v1/nexus/generators` needs the management token; shows only kinds, idle seconds, counts and free memory | CWE-200 |
| Hostile or oversized video frames | `Frame::new` checks side (at most 2048) and buffer length; `VideoSpec::validate` bounds block, radius, patch, thresholds and `min_box`; all motion indexes are clamped; a refine result of another size is refused (`refine-shape`) | CWE-20, CWE-125, CWE-400 |
| Forged or tampered efferent profile | Ed25519 signature over every section digest, trusted key ids only, bound to the component SHA-256, every field range-checked and reserved bytes zero; every flipped byte refused (unit test) | CWE-345, CWE-347, CWE-20, NIST SI-7 |
| Leaking prompts | nothing in these modules logs prompts or pixels | CWE-532 |
| Licence misuse | SD-Turbo and MusicGen fetched only with `--accept-licence` (owner OK 2026-12-01 for cloud tests), never bundled; SD VAE and TAESD are MIT | UNX-LEG |

## 4. How to use it

```bash
# Fetch MIT weights (pinned in scripts/real/models.lock.json)
python3 scripts/real/fetch_models.py fetch sd-vae-ft-mse taesd --dest ~/models
cargo build --release -p nexus-runtime --example ogec_decode_bench --example ogec_patch_profile

# OGEC-1: full / tiled / tiny on your photos
OGEC_RUNS=1 python3 tests/real/runtime/ogec_decode_measure.py --bench target/release/examples/ogec_decode_bench \
  --vae ~/models/sd-vae-ft-mse --taesd ~/models/taesd/taesd_decoder.safetensors \
  --images a.jpg b.jpg --sides 512 768 --tiles 32:8 64:8 --out /tmp/ogec1

# OGEC-2: needs SD-Turbo (licence opt-in)
python3 scripts/real/fetch_models.py fetch sd-turbo --accept-licence sd-turbo --dest ~/models
target/release/examples/ogec_patch_profile ~/models/sd-turbo /tmp/ogec2 4 2 512 0.05,0.1,0.2 -- "a red fox in snow, photo"

# OGEC-3: stream music over HTTP from a running server (one JSON line per chunk)
curl -N -X POST http://127.0.0.1:11436/v1/nexus/audio/generate/stream -H 'content-type: application/json' \
  -d '{"task":"text-to-audio","prompt":"calm piano melody","duration_secs":8,"seed":42}'

# OGEC-6: native speech (Apache-2.0, no opt-in), streamed and whole-clip
python3 scripts/real/fetch_models.py fetch parler-tts-tiny --dest ~/models   # place it in <models-dir>/parler-tts-tiny
curl -N -X POST http://127.0.0.1:11436/v1/nexus/speech/generate/stream -H 'content-type: application/json' \
  -d '{"input":"The weather is sunny and warm this afternoon.","description":"A calm male speaker with a low pitch.","seed":7}'
curl -X POST http://127.0.0.1:11436/v1/audio/speech -H 'content-type: application/json' \
  -d '{"model":"tts-1","input":"Good morning.","voice":"default","response_format":"wav"}' -o speech.wav
cargo build --release -p nexus-runtime --example ogec_tts_stream --example ogec_barge_in
OGEC_TTS_PRECISION=q8 target/release/examples/ogec_tts_stream ~/models/parler-tts-tiny ~/models/whisper-tiny /tmp/ogec6 42 20:10:3,43:20:3 -- "Hello there."

# OGEC-6c: fast native voice (MIT model + BSD-2-Clause dictionary, no opt-in); used by default when installed
python3 scripts/real/fetch_models.py fetch vits-ljs --dest ~/models          # place it in <models-dir>/vits-ljs
curl -N -X POST http://127.0.0.1:11436/v1/nexus/speech/generate/stream -H 'content-type: application/json' \
  -d '{"input":"The weather is sunny and warm this afternoon.","speed":1.1,"seed":7}'
#   "engine":"parler" (or a "description") picks Parler; "temperature":0 gives a repeatable flat reading
cargo build --release -p nexus-runtime --example ogec_vits_stream
target/release/examples/ogec_vits_stream ~/models/vits-ljs ~/models/whisper-tiny /tmp/ogec6c 42 24:256:13 -- "Hello there."

# OGEC-7: engines load on first use; release after 5 idle minutes, or after 30 s idle when under 2 GB free
NEXUS_GEN_IDLE_SECS=300 NEXUS_GEN_FREE_FLOOR_MB=2048 target/release/nexus-runtime serve --models-dir ~/models
curl -H "authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" http://127.0.0.1:11436/v1/nexus/generators

# OGEC-9: video loop vs per-frame on three fixed clips made from your photos (ffmpeg needed)
cargo build --release -p nexus-runtime --example ogec_video_loop
python3 -I tests/real/runtime/ogec_video_measure.py --bench target/release/examples/ogec_video_loop \
  --sd ~/models/sd-turbo --bg still.jpg --pan wide.jpg --obj object.png --out /tmp/ogec9 --frames 8 --side 512 --min-box 256

# Tiny-preview decode (TAESD in <models>/taesd/taesd_decoder.safetensors): about 1.8x faster per 512 px frame
NEXUS_SD_DECODE=tiny target/release/nexus-runtime serve --models-dir ~/models

# OGEC-14: one picture as a quick preview (Studio › Image does the same through POST /v1/nexus/tasks/image)
curl -s -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' http://127.0.0.1:11437/v1/nexus/image/generate \
  -d '{"task":"text-to-image","prompt":"a lighthouse at sunset","width":512,"height":512,"seed":11,"decode":"preview"}'

# Video-loop tests on a machine without ffmpeg (numpy clips; JPEG photos need Pillow or a PNG copy)
python3 -I tests/real/runtime/ogec_video_measure.py --backend numpy --bench target/release/examples/ogec_video_loop \
  --sd ~/models/sd-turbo --bg still.png --pan wide.png --obj object.png --out /tmp/ogec9np --frames 16 --side 512 --clips action --modes loop --min-box 256
python3 -I tests/real/runtime/_ogec_clips.py bg still.png 512 /tmp/bg.rgb   # then paint it with `ogec_video_loop perframe` for --ref

# OGEC-9c: compare with the look-ahead plate off (0) and on (8, the default): add `--plate 0` or `--plate 8`
# to ogec_video_measure.py, then score both outputs with ogec_video_trail.py

# OGEC-9b: loop faults without a model, then the trail score of SD-Turbo outputs
target/release/examples/ogec_video_loop proxy - clip.rgb 512 512 16 1 0.5 /tmp/out.rgb -- x
python3 -I tests/real/runtime/ogec_video_trail.py --bg still.jpg --obj object.png --ref bg_paint.rgb --frames 8 \
  --video loop=/tmp/ogec9/action_loop.mp4   # --mask alpha (default) or diff (the rule before 2026-12-22)

# OGEC-5: 20 barge-in trials (step = shipped cancel, chunk = old behaviour for comparison)
target/release/examples/ogec_barge_in ~/models/parler-tts-tiny step 20 42

# OGEC-3 text clock on any streamed text route
curl -N http://127.0.0.1:11436/api/generate -H 'content-type: application/json' \
  -d '{"model":"<model>","prompt":"Hello","stream":true,"nexus_timestamps":true}'

# OGEC-4: needs MusicGen small (licence opt-in)
python3 scripts/real/fetch_models.py fetch musicgen-small --accept-licence musicgen-small --dest ~/models
cargo build --release -p nexus-runtime --example ogec_music_stream
target/release/examples/ogec_music_stream ~/models/musicgen-small /tmp/ogec4 8 42 25:100:5 -- "calm piano melody"
```

In code: `decode_tiled(&latents, TileSpec { tile: 32, overlap: 8 }, |t| vae_decode(t))`, `TinyDecoder::load(path)?.decode(&latents)`, `mg.generate_streaming(prompt, 8.0, 42, 1.0, 250, StreamPlan { chunk_frames: 25, context_frames: 100, lookahead_frames: 5 }, &mut |chunk| { play(&chunk.samples); true })`.

## 5. Dependencies

No new crates. `candle-core`, `candle-nn`, `candle-transformers` 0.11.1 (already pinned; see `docs/SECURITY-LOG.md`).
Model files: `stabilityai/sd-vae-ft-mse` (MIT), `madebyollin/taesd` (MIT), `parler-tts/parler-tts-tiny-v1`
(Apache-2.0), pinned by commit and SHA-256 on 2026-12-01; `kakao-enterprise/vits-ljs` (MIT, revision 3bcb8321) and
`cmusphinx/cmudict` `cmudict.dict` (BSD-2-Clause, commit 74790861, SHA-256 81917843...) pinned on 2026-12-06. OGEC-6c
adds `gemm` 0.19.0 as a direct dependency of `nexus-runtime`; it was already in `Cargo.lock` through candle (no new
crate; status in `docs/SECURITY-LOG.md`). `kyutai/mimi` (CC-BY-4.0, revision 89091b3e, research harness only, attribution: Kyutai) pinned on 2026-12-07. No live CVE lookup applies to model weights; the Rust crates
are unchanged (candle 0.11.1 status in `docs/SECURITY-LOG.md`).

## 6. Limitations and known risks

- Tiling is **not lossless** for the SD VAE: its group normalisation and mid-block attention see only the tile
  (25-30 dB). Shared statistics only help when exact, which needs every tile alive (`synced`, memory at or above a
  full decode). For exact output with less memory use the banded decoder (default for SD-Turbo); it still needs
  about 0.66 GB at 512 px and 1.35 GB at 768 px and is 11-15% slower than candle's decode.
- A released engine reloads on the next request: 1-12 s on a warm disk in the measurement, longer on a cold one.
  Raise `NEXUS_GEN_IDLE_SECS` (or set it to 0) on machines with spare memory. Text models and the Whisper input
  engines are not managed by this loop.
- The video loop (`OGEC-9`) is a measured prototype, not a server route, and SD-Turbo image-to-image takes about
  66 s per 512 px frame on 4 vCPU. `OGEC-9b` fixed the loop's own trail (dragged strips at object edges), but with
  SD-Turbo each refine box is painted on its own. Refining boxes at strength 0.2 cut that trail (swept area 14.8 ->
  17.6 dB) and steadied pans, but on the owner's PC a large object still left a blurred box and a smear (13.1 dB).
  `OGEC-9c` removes that by painting uncovered background from one whole frame per 8 (24-25 dB in the cloud, about
  the per-frame level; 26.2 dB on the owner's PC; plan 9.23). It needs up to 8 frames of look-ahead and one whole-frame paint per
  window (moving objects 27-30% slower than without it, pans a third faster). The object itself is still painted
  lightly, and background uncovered only on a clip's very last frame still comes from a box.
  Per-frame refinement has no trail but flickers and costs about 2x more.
- `NEXUS_SD_DECODE=tiny` (TAESD) is lower quality than the full decoder (about 27 dB vs banded); use it for previews
  and the video loop, not for final pictures. It is chosen when the engine loads, not per request (plan 9.16).
- Tiled decoding is slower than a full decode because overlaps are decoded twice.
- The tiny decoder is lower quality than the full VAE; it is meant for previews and streaming.
- MusicGen streaming is approximate: chunked decoding differs slightly from decoding the whole clip (measured), and
  on CPU generation is slower than real time, so playback pauses between chunks.
- Native speech is still slower than real time on CPU: real-time factor about 5 with Q8 (11-12 at first), so a
  streamed sentence pauses between chunks; first audio arrives after about 1.2 s (plus about 4 s to load the model on
  the first request). Q8 changes the sampled tokens, so the voice is a different rendition than f32, equally
  intelligible in the measurement (Whisper tiny WER mean 0.17 vs 0.19). Whisper tiny word error rate on three test
  sentences was 0.33, 0.25 and 0.0. The model has no speed control and one voice family; `/v1/audio/speech` on it
  accepts only `voice: default`, `speed: 1.0` and `wav`. On the owner's PC (Ryzen 9 5900X) Piper synthesises
  80-150 times faster than NEXUS Q8 with comparable intelligibility (plan section 9.8), so Piper stays the preferred
  engine when installed and Parler is the no-install fallback; the native fast voice is now `OGEC-6c` (VITS).
- The VITS voice (`OGEC-6c`) is one fixed female US-English voice (LJ Speech); it takes no voice description and
  speaks English only. Words missing from the dictionary go through simple spelling rules and can be mispronounced
  (names, new words); numbers up to 12 digits, a few abbreviations and `& % + @` are spelled out. Its decoder uses
  `unsafe` calls into the `gemm` kernel; every call is bounds-checked first (`gemm_acc`). Not yet measured on the
  owner's PC or against Piper side by side.
- Barge-in assumes the microphone does not hear the speaker (headphones or echo cancellation). The time from the
  voice onset to silence is about 100 ms (the VAD's confirmation); the engine itself stops 0.4-1.0 s later when a
  codec decode is already running. The realtime WebSocket channel is not served yet; clients barge in by closing the
  stream.
- Freezing patches saves compute only in token-skipping models (diffusion transformers); SD-Turbo's U-Net still
  computes every position. The profiler measures the opportunity, not a speed-up.

## 7. Troubleshooting

| Error | Meaning |
|---|---|
| `weights-missing` / `weights-too-large` / `weights-invalid` | Wrong path, file over the cap, or not safetensors. |
| `tiny-decoder-load-failed:...` | The file is not the TAESD decoder layout (wrong tensor names or shapes). |
| `tile-spec-invalid` | Tile outside 8..=256 or overlap not below half the tile. |
| `latents-shape` | Latents not `(1, 4, h, w)` or a side above 512 cells. |
| `not-a-parler-folder` / `backend-unavailable` (speech stream 503) | `parler-tts-tiny` is not installed under the models folder. |
| `input-too-long` / `description-too-long` | The native voice speaks at most 600 characters per request; split longer text. |
| `description-unsupported` | `engine: vits` with a voice description: VITS has one fixed voice. Drop the description or use `engine: parler`. |
| `speed-unsupported` (stream) / `speed-out-of-range` | Only VITS changes speed (0.5..=2); Parler speaks at 1.0. |
| `engine-unknown` | `engine` must be `auto`, `vits` or `parler`. |
| `missing cmudict.dict` / VITS not chosen | The VITS folder needs `cmudict.dict` (fetched with `vits-ljs`); without it the routes fall back to Parler. |
| `speed-unsupported` / `voice-unknown` on `/v1/audio/speech` | The native engines serve voice `default`; only VITS accepts a speed other than 1.0 (0.5..=2). |
| `stats-source-invalid` / `unknown stats source` | `StatsSource` outside its limits, or not one of `t<n>`, `d<side>`, `oracle`, `synced`. |
| SD-Turbo picture differs between versions | Set `NEXUS_SD_DECODE=full` to compare with candle's decoder; the two must give the same PNG (`scripts/real/ogec_sd_decode_check.sh`). |
| `tiny-decoder-missing` on a preview | Fetch `taesd` (`fetch_models.py fetch taesd`) into the models folder, next to `sd-turbo` or inside it. Full-quality pictures still work. |
| `decode-invalid` / `preview-needs-sd-turbo` | `decode` is `preview` or `full`; previews come from SD-Turbo only (no negative prompt, guidance or sampler). |
| Video test stops with "not a PNG and Pillow is not installed" | No ffmpeg and no Pillow: convert the JPEG photos to PNG first, or put ffmpeg on PATH. |
| `step-hook-shape` / `profiler-shape` | A hook returned a tensor of another shape, or the size changed between steps. |

## 8. Test evidence

- `OGEC-14` quick-preview images: HTTP + Studio task route [`211643Z`](../../HistoryTest/runs/2026-12-07_211643Z_runtime-ogec_dc818f6/RUN.md) (7/7; 512 px 15.2 s vs 49.0 s, 26.5 dB vs full), UI [`212141Z`](../../HistoryTest/runs/2026-12-07_212141Z_claude-ui_dc818f6/RUN.md), desktop core [`212144Z`](../../HistoryTest/runs/2026-12-07_212144Z_claude-rust_dc818f6/RUN.md). Plan 9.19.
- Video loop without ffmpeg (numpy clips): [`213528Z`](../../HistoryTest/runs/2026-12-07_213528Z_runtime-ogec_dc818f6/RUN.md) (trail 17.3 / 17.1 dB, tiny 1.79x). Plan 9.19.
- `OGEC-11` step 1, Mimi codec natively: [`213603Z`](../../HistoryTest/runs/2026-12-07_213603Z_runtime-ogec_dc818f6/RUN.md) (frame-by-frame RTF about 1.0 on 4 vCPU, WER not worse than the input). Plan 9.21.
- First PC pass: [`204400Z`](../../HistoryTest/runs/2026-12-07_204400Z_runtime-ogec-pc_d4791e0/RUN.md) (VITS 16/16, idle release pass; video loop waits for the numpy backend run). Plan 9.18.

- `OGEC-6c` fast native voice: measurement [`210046Z`](../../HistoryTest/runs/2026-12-06_210046Z_runtime-ogec_5ffccd8/RUN.md) (parity 81 dB, RTF 0.39 / 0.50 streamed, first audio 354 ms, WER 0.028 vs Parler 0.378) and HTTP [`210108Z`](../../HistoryTest/runs/2026-12-06_210108Z_runtime-ogec_5ffccd8/RUN.md) (16/16 VITS, 19/19 Parler, 83 unit tests). Plan 9.14.

- `OGEC-13` efferent profile: [`200129Z`](../../HistoryTest/runs/2026-12-05_200129Z_runtime-ogec_e8d0c2b/RUN.md) (real SD-Turbo profile written and verified; four refusals). Plan 9.13.

- `OGEC-9` video loop: [`143229Z`](../../HistoryTest/runs/2026-12-05_143229Z_runtime-ogec_70d2fcb/RUN.md) (per-frame baseline and first loop), [`151035Z`](../../HistoryTest/runs/2026-12-05_151035Z_runtime-ogec_d4b3729/RUN.md), [`152645Z`](../../HistoryTest/runs/2026-12-05_152645Z_runtime-ogec_b4050fc/RUN.md) (shipped loop: still 7.7x,
  pan 2.3x and steadier, moving object 2.6x with a trail). Plan 9.12.
- `OGEC-8a` many-step patch profile and few-step vs many-step CLIP check: [`114936Z`](../../HistoryTest/runs/2026-12-22_114936Z_runtime-ogec_377cf20/RUN.md) (SD-Turbo 1-4 steps 0.32-0.33 vs SD 2.1 20 steps 0.335; permanent patch freezing negative). Plan 9.24.
- `OGEC-9c` look-ahead plate: [`092752Z`](../../HistoryTest/runs/2026-12-22_092752Z_runtime-ogec_3fd0f0e/RUN.md) (swept area 15.3 -> 25.1 dB and 17.3 -> 24.2 dB, pan 1.5x faster). Plan 9.23.
- `OGEC-9b` trail: proxy matrix [`225241Z`](../../HistoryTest/runs/2026-12-06_225241Z_runtime-ogec_6c0d66c/RUN.md) (moving object 37.6 -> 52.6 dB, still and pan
  unchanged), trail scores [`225301Z`](../../HistoryTest/runs/2026-12-06_225301Z_runtime-ogec_6c0d66c/RUN.md) (SD-Turbo 13.8 -> 14.8 dB; per-frame 24.2 dB) and the SD-Turbo runs
  listed in plan 9.15.
- Tiny-preview decode: one frame [`063404Z`](../../HistoryTest/runs/2026-12-07_063404Z_runtime-ogec_2604da3/RUN.md) (84 s -> 47 s, 27.3 dB vs banded), video loop [`063654Z`](../../HistoryTest/runs/2026-12-07_063654Z_runtime-ogec_2604da3/RUN.md) (1.65x), unit tests [`064249Z`](../../HistoryTest/runs/2026-12-07_064249Z_runtime-ogec_2604da3/RUN.md). Box strength: 0.3 [`032808Z`](../../HistoryTest/runs/2026-12-07_032808Z_runtime-ogec_90d925d/RUN.md), 0.2 [`035330Z`](../../HistoryTest/runs/2026-12-07_035330Z_runtime-ogec_90d925d/RUN.md), 384 px boxes [`033915Z`](../../HistoryTest/runs/2026-12-07_033915Z_runtime-ogec_90d925d/RUN.md), trail scores
  [`040226Z`](../../HistoryTest/runs/2026-12-07_040226Z_runtime-ogec_90d925d/RUN.md), still and pan at 0.2 [`040242Z`](../../HistoryTest/runs/2026-12-07_040242Z_runtime-ogec_90d925d/RUN.md).

- `OGEC-7` release of idle engines: [`2026-12-01_232648Z_runtime-ogec_36bf007`](../../HistoryTest/runs/2026-12-01_232648Z_runtime-ogec_36bf007/RUN.md) (17 of 17; idle 613 MB, loaded up to
  5.8 GB, released back to about 0.67 GB, `/health` under 6 ms) and the first run
  [`2026-12-01_231734Z_runtime-ogec_36bf007`](../../HistoryTest/runs/2026-12-01_231734Z_runtime-ogec_36bf007/RUN.md) (15 of 17, the status-route token gap it found is fixed). Plan 9.11.

- `OGEC-1b` lower-memory decoding: [`203817Z`](../../HistoryTest/runs/2026-12-01_203817Z_runtime-ogec_125c731/RUN.md)
  (shared statistics, 768 px), [`221048Z`](../../HistoryTest/runs/2026-12-01_221048Z_runtime-ogec_f6a7b3b/RUN.md)
  (final: banded exact at 657 / 1353 MB vs 1470 / 3280 MB) and
  [`224126Z`](../../HistoryTest/runs/2026-12-01_224126Z_runtime-ogec_f6a7b3b/RUN.md) (SD-Turbo PNG identical with
  either decoder). Plan section 9.10.

- `OGEC-1` decoding: [`2026-12-01_014503Z_runtime-ogec_70c4366`](../../HistoryTest/runs/2026-12-01_014503Z_runtime-ogec_70c4366/RUN.md)
  (5 photos, 512 and 768 px). At 768 px: full VAE 58.6 s and 3270 MB working memory; 32-cell tiles 470 MB but 105 s
  and 3 to 5 dB lower PSNR; TAESD 6.7 s. Full table in the plan, section 9.1.
- `OGEC-2` profiler: [`2026-12-01_022748Z_runtime-ogec_37b67ad`](../../HistoryTest/runs/2026-12-01_022748Z_runtime-ogec_37b67ad/RUN.md)
  and the visual review [`2026-12-01_024614Z_runtime-ogec_37b67ad`](../../HistoryTest/runs/2026-12-01_024614Z_runtime-ogec_37b67ad/RUN.md).
  Patch predictions change more at later steps, so few patches freeze early; plan section 9.2.
- `OGEC-4` streaming: [`2026-12-01_031251Z_runtime-ogec_c843874`](../../HistoryTest/runs/2026-12-01_031251Z_runtime-ogec_c843874/RUN.md):
  first audio about 4 s instead of 75 s for an 8 s clip; 2 s of left context keeps the joined stream within 27-28 dB
  of the one-shot decode. Unchanged `generate()`: [`2026-12-01_031242Z_runtime-ogec_c843874`](../../HistoryTest/runs/2026-12-01_031242Z_runtime-ogec_c843874/RUN.md).
- `OGEC-3` HTTP stream: [`2026-12-01_033838Z_runtime-ogec_af30849`](../../HistoryTest/runs/2026-12-01_033838Z_runtime-ogec_af30849/RUN.md),
  15 of 15 checks (contract, gate, signed output, disconnect).
- `OGEC-6` native speech: measurement [`2026-12-01_035954Z_runtime-ogec_b7a33ae`](../../HistoryTest/runs/2026-12-01_035954Z_runtime-ogec_b7a33ae/RUN.md) (first audio 3.3-3.7 s with
  20-frame chunks vs 31-48 s whole clip; real-time factor 11-12; streams 32-56 dB from the whole clip; Whisper tiny WER
  mean 0.19), live HTTP [`2026-12-01_041128Z_runtime-ogec_90cd6b9`](../../HistoryTest/runs/2026-12-01_041128Z_runtime-ogec_90cd6b9/RUN.md) (19 of 19 checks).
- `OGEC-6b` speed-up: cached description attention [`2026-12-01_094709Z_runtime-ogec_eae11a7`](../../HistoryTest/runs/2026-12-01_094709Z_runtime-ogec_eae11a7/RUN.md) (same WAVs, 1.1-1.2x),
  all-Q8 failure [`2026-12-01_100038Z_runtime-ogec_e0162b9`](../../HistoryTest/runs/2026-12-01_100038Z_runtime-ogec_e0162b9/RUN.md) (speech did not stop), Q8 with f32 heads
  [`2026-12-01_103738Z_runtime-ogec_6496fdb`](../../HistoryTest/runs/2026-12-01_103738Z_runtime-ogec_6496fdb/RUN.md) (real-time factor 5.0, WER mean 0.17, first audio 1.2 s), live HTTP
  rerun [`2026-12-01_104409Z_runtime-ogec_aa4ae27`](../../HistoryTest/runs/2026-12-01_104409Z_runtime-ogec_aa4ae27/RUN.md) (19 of 19).
- Native speech vs Piper on the owner's PC: [`2026-12-01_150926Z_ogec-tts-pc_0224562`](../../HistoryTest/runs/2026-12-01_150926Z_ogec-tts-pc_0224562/RUN.md)
  (Q8 real-time factor 2.5-4.3, first audio about 1 s; Piper in process 67-142 ms per 3 s sentence; WER comparable).
- `OGEC-5` barge-in: 20 trials each, chunk-only cancel [`191646Z`](../../HistoryTest/runs/2026-12-01_191646Z_runtime-ogec_efb6a81/RUN.md),
  per-step cancel [`191527Z`](../../HistoryTest/runs/2026-12-01_191527Z_runtime-ogec_efb6a81/RUN.md) and shipped
  [`192117Z`](../../HistoryTest/runs/2026-12-01_192117Z_runtime-ogec_5d8f232/RUN.md): silence 95-104 ms after the voice starts, engine freed
  median 0.45-0.49 s instead of 1.10 s; live HTTP [`192308Z`](../../HistoryTest/runs/2026-12-01_192308Z_runtime-ogec_5d8f232/RUN.md) (19 of 19, next request 1.3 s instead of 2.7 s).
- `OGEC-3` text clock: [`2026-12-01_104408Z_runtime-ogec_aa4ae27`](../../HistoryTest/runs/2026-12-01_104408Z_runtime-ogec_aa4ae27/RUN.md) (`tests/ogec_text_clock_http.rs`, four routes).
- Unit tests: `ogec_barge::tests` (2), `speech_vad::tests::streaming_detector_finds_speech_start_and_end_in_20ms_pieces`, `ogec_tts::tests` (includes `live_fast_decoder_matches_candle_generate`), `ogec_speech::tests`, `ogec_output::tests::text_clock_counts_tokens_and_chunks`, `ogec_output::tests` (4), `ogec_decode::tests` (6), `ogec_sampler::tests` (5), `audio_musicgen_candle::tests::stream_plan_is_validated`, run in the suite archived with the PR.
