# Omnimodal generative cortex: tiled and tiny decoding, patch-convergence profiler, streaming music (OGEC-1 to OGEC-4)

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

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Malicious weight file (code execution) | safetensors only, loaded from a size-capped in-memory buffer; no pickle, no mmap | CWE-502, CWE-400, NIST SI-10 |
| Oversized inputs exhausting memory | `MAX_TINY_DECODER_BYTES`, `MAX_LATENT_SIDE`, `TileSpec::validate` (tile 8..=256, overlap < tile/2), checked multiplications | CWE-400, CWE-190, NIST SC-5 |
| Malformed tensors from a hook | replacement predictions of another shape are refused (`step-hook-shape`); profiler checks shape per step | CWE-20 |
| Bypassing the content gate with previews | rule `OGEC-SR-1`: no preview or partial output leaves the server before the gate passes it; the step hook and tiny decoder are not exposed over HTTP | plan section 8 |
| Unbounded streaming state | `StreamPlan::validate`: chunk 0 or 5..=500 frames, context and lookahead at most 250 frames; clip 1..=30 s as before | CWE-400, CWE-20 |
| Streamed audio bypassing the gate or the mark | prompt gate, consent and limits run before the first byte; the `start` line labels the stream `ai_generated`; the finished clip is stored, signed and announced; a cancelled stream stores nothing. Raw PCM chunks carry no embedded mark (accepted risk, SECURITY-LOG) | OGEC-SR-1, OGEC-SR-5, EU AI Act Art. 50 |
| Client disconnect leaving work running | the failed send cancels generation at the next chunk; engine freed (measured) | OGEC-SR-4, CWE-400 |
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

# OGEC-4: needs MusicGen small (licence opt-in)
python3 scripts/real/fetch_models.py fetch musicgen-small --accept-licence musicgen-small --dest ~/models
cargo build --release -p nexus-runtime --example ogec_music_stream
target/release/examples/ogec_music_stream ~/models/musicgen-small /tmp/ogec4 8 42 25:100:5 -- "calm piano melody"
```

In code: `decode_tiled(&latents, TileSpec { tile: 32, overlap: 8 }, |t| vae_decode(t))`, `TinyDecoder::load(path)?.decode(&latents)`, `mg.generate_streaming(prompt, 8.0, 42, 1.0, 250, StreamPlan { chunk_frames: 25, context_frames: 100, lookahead_frames: 5 }, &mut |chunk| { play(&chunk.samples); true })`.

## 5. Dependencies

No new crates. `candle-core`, `candle-nn`, `candle-transformers` 0.11.1 (already pinned; see `docs/SECURITY-LOG.md`).
Model files: `stabilityai/sd-vae-ft-mse` (MIT), `madebyollin/taesd` (MIT), pinned by commit and SHA-256 on 2026-12-01.

## 6. Limitations and known risks

- Tiling is **not lossless** for the SD VAE: its group normalisation and mid-block attention see only the tile.
  Planned fix `OGEC-1b` (shared group-norm statistics).
- Tiled decoding is slower than a full decode because overlaps are decoded twice.
- The tiny decoder is lower quality than the full VAE; it is meant for previews and streaming.
- MusicGen streaming is approximate: chunked decoding differs slightly from decoding the whole clip (measured), and
  on CPU generation is slower than real time, so playback pauses between chunks.
- Freezing patches saves compute only in token-skipping models (diffusion transformers); SD-Turbo's U-Net still
  computes every position. The profiler measures the opportunity, not a speed-up.

## 7. Troubleshooting

| Error | Meaning |
|---|---|
| `weights-missing` / `weights-too-large` / `weights-invalid` | Wrong path, file over the cap, or not safetensors. |
| `tiny-decoder-load-failed:...` | The file is not the TAESD decoder layout (wrong tensor names or shapes). |
| `tile-spec-invalid` | Tile outside 8..=256 or overlap not below half the tile. |
| `latents-shape` | Latents not `(1, 4, h, w)` or a side above 512 cells. |
| `step-hook-shape` / `profiler-shape` | A hook returned a tensor of another shape, or the size changed between steps. |

## 8. Test evidence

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
- Unit tests: `ogec_output::tests` (4), `ogec_decode::tests` (6), `ogec_sampler::tests` (5), `audio_musicgen_candle::tests::stream_plan_is_validated`, run in the suite archived with the PR.
