# Neuro-Synaptic exact reuse caches (`NNS-4`)

## 1. Overview

The second piece of the Nexus Neuro-Synaptic Runtime plan ([`roadmap/NEURO-SYNAPTIC-PLAN.md`](../roadmap/NEURO-SYNAPTIC-PLAN.md)),
and the lossless form of the "predictive coding" idea in the design document: do not compute again what has not
changed.

- **Image soft tokens.** When the same picture (same size, same pixels) is sent again, for example in every turn of a
  chat about one photo, the vision encoder is not run again. On Gemma 3 4B on the cloud CPU that saves about 56 s per
  repeated picture; the stored result comes back in about 1 ms.
- **Text embeddings.** When the same text is embedded again (re-indexing a document, repeated queries), the
  embedding model is not run again. On Qwen3-Embedding 0.6B: 2.3 s for 8 passages, then 0.01 ms.
- **Silent audio windows (opt-in).** Whisper reads audio in 30-second windows. With `NEXUS_ASR_SKIP_SILENT=1`, a
  window with no speech at all is skipped. It saves time and removes the words Whisper sometimes writes for pure
  silence (on the test recording, a stray "you" after each silent window).

The two caches are **exact**: a hit returns the stored result, bit for bit what a fresh run gives (tested). Both are
**off by default** (rule `NNS-SR-1`) and turned on with `NEXUS_NNS_REUSE=on` or `engine.set_reuse_caches(true)`.
Silent-window skipping can change the text, so it is off by default too.

## 2. How it works

```mermaid
flowchart LR
  A[picture / text] --> K[SHA-256 of every input byte + domain tag]
  K --> C{in cache?}
  C -- yes --> R[stored result, last-used updated]
  C -- no --> E[run encoder] --> S[store if it fits the caps, evict least recently used] --> R
  G[set_adapter / set_activation_gate / set_gate_profile] --> X[clear text cache]
```

- `crates/nexus-runtime/src/reuse_cache.rs`: `ExactCache<V>` (bounded least-recently-used map from a 32-byte key to a
  value), `key(domain, parts)` (SHA-256 over a domain tag and length-prefixed parts), `CacheStats` (hits, misses,
  evictions, entries, bytes, saved compute time) and `enabled_from_env`.
- `crates/nexus-runtime/src/engine.rs`:
  - `encode_image` looks up the key of (width, height, pixels) before running the Gemma 3 vision encoder.
  - `embed_text` looks up the key of the prompt text before the embedding forward pass. The server's `/v1/embeddings`,
    `/api/embed` and rerank routes go through it.
  - `set_adapter`, `set_activation_gate` and `set_gate_profile` clear the text cache, because those change what the
    embedding model computes. The vision encoder does not use adapters or the gate, so its cache stays.
  - `reuse_cache_stats()` returns `(images, texts)` counters.
- `crates/nexus-runtime/src/speech_asr_candle.rs`: `WhisperAsr::skip_silent_windows` and `window_is_silent`. A window is
  skipped only when both hold: its loudest 30 ms frame is below -40 dBFS, and the voice-activity detector
  (`speech_vad.rs`, start threshold 0.2, no minimum length) finds no segment. Loud audio is always transcribed.
  Language detection runs on the first window that is not skipped. `Transcription::windows_skipped` reports the count.

Caps: images 128 MiB (about 12 Gemma 3 pictures of 2.6 MB each), texts 32 MiB, at most 65,536 entries each. A value
larger than the whole cap is returned but not stored.

### Audio windows (NNS-11, 2026-12-02)

Voxtral (native audio input) encodes each 30 s window on its own. When the caches are on, a window whose log-mel
values are bit-identical to one encoded before gets the stored tokens (`audio_voxtral::encode_cached`, key =
SHA-256 over the window's values). A streaming client that re-sends the growing clip then pays only for the new
window: 1.95x less encoder time over 11 prefixes of a 103.5 s stream, tokens identical
([plan section 7.14](../roadmap/NEURO-SYNAPTIC-PLAN.md)). Near-duplicate video frames (with a tolerance) are a
separate switch, `NEXUS_NNS_FRAME_REUSE`.

### Patch-level reuse inside the vision encoder (NNS-11 part 2, 2026-12-07)

`NEXUS_NNS_TOKEN_REUSE=<relative tolerance>` (0.001 to 1, off by default; SigLIP encoders: Gemma 3, SmolVLM) keeps the
last frame's per-layer activations and recomputes Q/K/V and the MLP only for patches that moved by more than the
tolerance; attention runs for every patch. Measured negative on SmolVLM-256M: at best 1.5x faster with 22 of 30
captions unchanged on a still scene with one moving box, and no gain on ordinary video
([plan section 7.21](../roadmap/NEURO-SYNAPTIC-PLAN.md)). It holds about `6 x layers x patches x width x 4` bytes
(capped at 4 GiB; Gemma 3 about 3 GB) and, like the caches, reveals by timing that a similar picture came just before.

### On-disk image token cache in NXDB (NXDB-42, 2026-12-20)

The in-memory image cache is lost when the runtime stops. `NexusEngine::attach_nxdb_encoder_cache(dir, max_bytes)`
adds an on-disk layer in an NXDB folder (nexus-database `vision::EncoderCache`): after a restart, a picture this
model already encoded is read back instead of running the vision encoder.

- Key: (encoder id, picture id). The encoder id is SHA-256 over the vision spec and every vision tensor (`v.*`,
  `mm.*`: name, dtype, bytes), so another model, projector or changed weights never hit. The picture id is SHA-256 of
  the decoded size and pixels, the exact input the encoder sees.
- Value: the soft tokens as f32 bit patterns (`rows u32, width u32, f32 LE ...`), so answers are unchanged.
- Reads: every chunk is hash-checked by the partition reader; the header must match the byte count and the width must
  equal the model's hidden size; anything else is a miss and the encoder runs (fail safe). Entries are capped at
  256 MiB, the folder at `max_bytes` (oldest evicted).
- Not used for Qwen3-VL DeepStack pictures (their extra per-layer vectors are not stored).

Measured on SmolVLM-256M (release, cloud, `tests/nxdb_vision_cache_real.rs` with `NEXUS_REAL_VISION_GGUF`): 8
pictures x 2 questions give the same 16 answers as the GGUF pair without NXDB; after a restart all 8 second questions
hit the cache (8 hits, 0 encodes); encoder 1,543 ms per picture vs 0.4 ms per cache hit; 8 corrupted entries are
counted and re-encoded with the same answer. Image lookup on mean-pooled real tokens (nexus-database
`EmbeddingIndex`): pictures with pixel noise found 8/8 at recall@1 in f32 and int8.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| RAM exhaustion by many distinct inputs | Byte cap and entry cap per cache; least recently used entries are evicted; an oversized value is never stored. | CWE-400, NIST SC-5 |
| Two different inputs sharing an entry | SHA-256 over every byte, with a domain tag and length prefixes (`["ab","c"]` and `["a","bc"]` differ; image and text keys never meet). | CWE-328, NIST SC-13 |
| Stale result after the model changes | The text cache is cleared on every adapter, gate or gate-profile change; keys carry a version tag (`/v1`). | CWE-672 |
| Cached value supplied by a client | Values are only ever the engine's own output; clients cannot write to a cache. | CWE-345 |
| Races | One mutex guards the map and counters; the encoder runs outside the lock; a double miss just computes twice and stores the same value. | CWE-362 |
| Information exposure | Nothing is written to disk or logged; counters hold counts and times only. | CWE-200, CWE-532 |
| Timing side channel on a shared server | A hit is much faster than a miss, so a client could learn whether the same picture or text was sent recently by anyone. The caches are off by default; turn them on only for a single user (SECURITY-LOG 2026-12-01). Turning them off at run time also drops every entry. | CWE-208 |
| Speech dropped by skipping | Opt-in only; two conditions (absolute loudness and the detector) must both say silent; non-finite samples or a detector error keep the window. | CWE-754, fail safe |

## 4. How to use it

Turn the caches on for a single-user setup (keep them off on a server shared between users):

```bash
NEXUS_NNS_REUSE=on nexus-runtime serve --models-dir ~/models
```

To skip silent windows in transcription:

```bash
NEXUS_ASR_SKIP_SILENT=1 nexus-runtime serve --models-dir ~/models
```

From Rust: `engine.set_reuse_caches(true)`, `engine.reuse_cache_stats()`; `asr.skip_silent_windows = true` on a `WhisperAsr`.

Measure on real models (each test prints one `NNS_REUSE_RESULT` JSON line):

```bash
NEXUS_NNS_EMBED_MODEL=~/models/qwen3-embedding.nexus \
NEXUS_NNS_VISION_MODEL=~/models/gemma3-4b-q8.nexus \
NEXUS_NNS_WHISPER_DIR=~/.cache/nexus-real-models/whisper-tiny \
NEXUS_NNS_SPEECH_WAV=jfk.wav \
cargo test --release -p nexus-runtime --test nns_reuse -- --nocapture --test-threads 1
```

| Variable | Values | Default | Effect |
|---|---|---|---|
| `NEXUS_NNS_REUSE` | `on`, `off`, `1`, `0` | off | Turns both exact caches on or off; other values leave them off with one warning (`NNS-SR-2`). Read when a model loads. |
| `NEXUS_ASR_SKIP_SILENT` | `1` | unset | Skip silent 30-second windows in Whisper. Only `1` turns it on. Read when a Whisper model loads. |

## 5. Dependencies

No new third-party dependencies. `sha2` was already a workspace dependency of `nexus-runtime`. CVE check: nothing new
to check (2026-12-01).

## 6. Limitations and known risks

- Only exact repeats hit. A picture re-encoded as JPEG, resized or with one changed pixel is a different input (tested:
  one changed pixel costs a full encode). Near-duplicate reuse with a tolerance is `NNS-11`.
- The caches live in RAM for the life of the loaded model and are not shared between processes or kept across
  restarts.
- Chat models used for embeddings (mean of token embedding rows) are not cached; that path is already cheap.
- Timing side channel on shared servers (section 3); turn the caches off there.
- Silent-window skipping uses the signal-processing detector, not a trained model. A whispered word in a very quiet
  recording (below -40 dBFS peak) could be skipped; that is why it is opt-in.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `NEXUS_NNS_REUSE: expected on or off; caches stay off` on stderr | Unknown value. | Use `on` or `off`. |
| No hits at all | The caches are off by default. | `NEXUS_NNS_REUSE=on` or `set_reuse_caches(true)`. |
| No hits for a picture sent twice | The client re-encoded or resized it, so the pixels differ. | Send the same file bytes; check `reuse_cache_stats()`. |
| Whisper misses quiet speech | `NEXUS_ASR_SKIP_SILENT=1` skipped a very quiet window. | Unset it, or normalise the recording's volume. |
| RAM higher than expected | Up to 416 MiB for the three caches (images 128, audio windows 256, texts 32). | `NEXUS_NNS_REUSE=off`. |

## 8. Test evidence

- Off by default (`NNS-SR-1`), 2026-12-01 follow-up, unit and real-model tests: [`2026-12-01_020156Z_runtime_19ecffb`](../../HistoryTest/runs/2026-12-01_020156Z_runtime_19ecffb/RUN.md).
- Real models, all exact: [`2026-12-01_014714Z_runtime_70135ed`](../../HistoryTest/runs/2026-12-01_014714Z_runtime_70135ed/RUN.md).
  Gemma 3 4B picture: 59.5 s encode, 1.3 ms hit, one changed pixel 55.6 s. Qwen3-Embedding 0.6B: 2374 ms for 8
  passages, 0.011 ms on repeat. Whisper tiny on 4 windows (speech, silence, speech, faint noise): 4.3 s to 3.1 s,
  2 windows skipped, the stray "you" after each silent window removed, speech text unchanged.
- Patch-level reuse inside the encoder (negative): [`2026-12-07_090643Z_runtime-nns-tokens-real_2a5c81c`](../../HistoryTest/runs/2026-12-07_090643Z_runtime-nns-tokens-real_2a5c81c/RUN.md).
- Unit and synthetic tests, 31 passed (the three real-model tests skip without their variables): [`2026-12-01_015131Z_runtime_70135ed`](../../HistoryTest/runs/2026-12-01_015131Z_runtime_70135ed/RUN.md).
