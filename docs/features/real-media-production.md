# Real media production, content gate, provenance mark and output quarantine

*Added 2026-11-28 (thread "Build real media production and content safeguards"); extended the same day with real speech, transcription and a model safety layer. Closes real-run findings W5-F6 and W5-F3 and closes W5-F12 for text, speech, transcription and image generation (at that time without video and music); the same day it gained real image generation (SD-Turbo) and an image safety classifier (see [`qa/real-run/bug-ledger.md`](../qa/real-run/bug-ledger.md) `RRB-018`, `RRB-020`, `RRB-026`).*

## 1. Overview

Before this change no production route made real output and no safeguard rule saw content. This feature adds, in the `nexus-runtime` crate:

- a **content gate** (`media_content_gate.rs`) that every prompt and every output passes through, with a locked, fail-closed child-safety core, a switchable child-safety broad screen (2026-12-13, [why](child-safety-broad-screen.md)) and the switchable intimate-content rule (`UNX-D10`);
- an **EU AI Act Article 50 provenance mark** (`media_provenance.rs`) written into every produced WAV and PNG and into a sidecar for every output;
- an **output registry** (`media_output_registry.rs`) that stores each output with a durable record linked to its consent, so that **revoking a consent quarantines its outputs** (`UNX-SEC-18`);
- a **production pipeline** (`media_produce.rs`) and the first real backend, text production through the existing runtime engine. Real **speech synthesis** (Piper, an isolated user-installed worker) and real **transcription** (Whisper run natively with `candle`) use the same pipeline, and a **DistilBERT text safety model** is the model layer of the gate. Real **image generation** (SD-Turbo run natively with `candle`) and a **ViT image safety classifier** complete the image path. **Music** (MusicGen small) and **video** (Text2Video-Zero on the installed SD 2.1 folder, an animated GIF; see [native video generation](native-video-generation.md)) came later and use the same gates and the same mark. A route whose model folder is not installed still refuses and names what is missing.

## 2. How it works

```mermaid
flowchart LR
  A[request] --> B[prompt gate]
  B -->|deny| X[403 content-blocked + PolicyBlock event]
  B --> C[consent gate: evaluate_job]
  C -->|deny| X
  C --> D[backend run on a blocking worker]
  D --> E[output gate]
  E -->|deny| X
  E --> F[provenance mark]
  F --> G[store output + record.json]
  G --> H[link to consent]
  R[consent revoked] --> Q[move outputs of that consent to .quarantine]
```

Routes (all under `/v1/nexus/production/`, so the management token and local-origin check apply):

| Route | What it does |
|---|---|
| `POST /v1/nexus/production/text` | Generate text with a loaded model; gate, mark, store. Body: `model`, `prompt`, optional `max_tokens` (1 to 1024), `temperature`, `seed`, `consent_id`. |
| `GET /v1/nexus/production/outputs` | Live and quarantined output records. |
| `GET /v1/nexus/production/outputs/:id` | The bytes of one live output (`nosniff`); quarantined answers 410. |
| `GET /v1/nexus/production/safety-status` | The installed classifiers. |
| `POST /v1/nexus/image/generate` | Real text-to-image (`task` `text-to-image`) when an SD-Turbo folder is installed: `prompt`, `width` and `height` (multiples of 64, 64 to 768, default 512), `steps` (1 to 8, default 1), `seed`, optional `consent_id`. With a multi-step SD 2 folder installed (NRT-7, [native-multistep-diffusion.md](native-multistep-diffusion.md)), a request with more than 8 steps (up to 100, default 25), `cfg_scale` above 1, a `negative_prompt` or a `sampler_name` goes to that model instead, through the same gates. The prompt passes the gate as an Image prompt, the pixels pass the output gate, the PNG is marked, stored and returned as `image_base64`. Without the model the honest refusal stays. Optional `engine` (`sd-turbo`, `sd2`, `sdxl`, `sana`, `instruct-pix2pix`) asks for one engine and no other; one that is missing, off or unable answers `engine-cannot-serve-this-request`. Image-to-image (`task` `image-to-image`): add `init_output_id` (one of our own image outputs) or `init_image_base64` (a PNG, 8 MiB at most, 4096 per side; needs a face-identity `consent_id`), and `denoising_strength` (0.05 to 1.0, default 0.6). The starting picture is decoded with bounded in-tree code, fitted to the size and passes the output gate with the prompt before it is used. |
| `POST /v1/images/generations` | The OpenAI-shaped route onto the same pipeline (`n` 1 only, `size` `WxH`, `response_format` `b64_json` or `url`, plus `seed`, `steps`, `consent_id`). Without the model: 501 `backend-unavailable`. |
| `GET /v1/nexus/production/signing-key` | The public half of the installation's Ed25519 signing key (`alg`, `key_id`, `public_key`). The private key is never served. |
| `POST /v1/nexus/production/verify-output` | `{ "id": "out_..." }`: checks the stored file against its mark, sidecar and this installation's key (`content_matches_mark`; `signature` valid, unsigned, invalid or no-mark; `made_by_this_installation`; `sidecar_matches_file`). |
| `POST /v1/nexus/production/verify-file` | The raw bytes (at most 4 MiB) of an exported WAV, PNG or GIF: reads the embedded mark, verifies its signature, and compares the content with the digest in the mark (`content_matches_mark`: `true`, `false`, or `null` without a mark or when a C2PA manifest moved bytes). Nothing is stored. In NEXUS Desktop: Studio › Gallery › Was this made with AI? |
| `POST /v1/nexus/production/safety-check` | Run the gate on a text (`text`, `media_kind` image, voice or video) and answer allow or deny; generates nothing. |
| `POST /v1/nexus/audio/generate` | Real text-to-music (`task` `text-to-audio`) with an installed MusicGen small folder: `prompt`, `duration_secs` (1 to 30, default 10), `seed`, `temperature` (0 to 2, default 1), `top_k` (1 to 500, default 250), optional `consent_id`. The prompt passes the gate (locked child-safety rule), the clip is a 32 kHz mono 16-bit WAV, signed and marked, stored and returned as `audio_base64`. Without the model the honest refusal stays. The weights are CC-BY-NC 4.0 (non-commercial): `fetch_models.py fetch musicgen-small --accept-licence musicgen-small`. |
| `POST /v1/nexus/audio/generate/stream` | The same request answered as NDJSON while MusicGen is generating (OGEC-3, [feature](omnimodal-generative-cortex.md)): a `start` line (`ai_generated: true`, gate result, no prompt), `chunk` lines (`seq`, `t_ms` on the clip clock, `sample_offset`, `samples`, `elapsed_ms`, `last`, `pcm_base64` 16-bit little-endian PCM), then `done` (the stored, signed WAV record) or `error`. Refusals come before any audio. Closing the connection stops generation and stores nothing. |
| `POST /v1/nexus/speech/generate/stream` | Native speech (OGEC-6 / OGEC-6c, [feature](omnimodal-generative-cortex.md)): body `{"input", "description"?, "seed"?, "temperature"?, "max_seconds"?, "engine"?, "speed"?}`. `engine` is `auto` (default: VITS `vits-ljs` at 22.05 kHz when installed and no description is given, else Parler at 44.1 kHz), `vits` or `parler`; `speed` 0.5..=2 works on VITS only; on VITS `temperature` scales the noise (0 = repeatable); the text and the voice description pass the content gate before any audio; NDJSON `start` / `chunk` / `done` lines at 44.1 kHz like the music stream (0.23 s chunks, Q8 decoder, first audio about 1.2 s); the finished sentence is stored and signed; a disconnect stores nothing. `POST /v1/audio/speech` falls back to this engine when no Piper worker is installed (voice `default`, speed 1.0, `wav`). |
| `POST /v1/audio/speech` | Real text to speech with the installed Piper voice (`response_format` must be `wav`; `voice` is `default` or the installed voice name). The text passes the gate first; the WAV is marked and stored. Without a worker and voice, or on a system that cannot isolate the worker, the built-in voice speaks; without one too: the honest `backend-unavailable` refusal. |
| `POST /v1/audio/transcriptions` | Real transcription of a WAV upload (multipart or raw `audio/wav`) with an installed Whisper folder. `response_format` is `json`, `text`, `verbose_json` (with `segments` and the detected `language`), `srt` or `vtt`; an unset or `auto` language is detected on the first window. The transcript passes the gate, is marked and stored as a `.txt` output. Subtitle cue text cannot inject structure (`-->`, blank lines and control characters are removed). |
| `POST /v1/nexus/audio/vad` | Voice-activity detection (added 2026-11-29): a raw WAV body (`audio/wav`) or multipart with a `file` part; optional query `threshold` (0.05 to 0.95, default 0.5), `prefix_padding_ms` (0 to 2000, default 300), `silence_duration_ms` (50 to 5000, default 500), `min_speech_ms` (0 to 5000, default 120), the realtime `server_vad` names. Answers `report.segments` (`start_ms`, `end_ms`, `mean_probability`), `speech_ratio`, `noise_floor_db`. Nothing is stored. See section 6a. |
| `POST /v1/nexus/audio/voice-clone` | Voice cloning (added 2026-11-29, management token): multipart with a `file` part (the reference WAV, 3 to 60 s) and the fields `input` (text, required), `consent_id` and `speed` (0.25 to 4); any other field is a named 400. The text passes the gate (locked child-safety rule), a valid voice-cloning consent is required while `ms-voice-cloning-consent` is on, Piper speaks the text and the isolated kNN-VC worker re-voices it in the reference speaker's voice. The WAV (16 kHz mono) is marked, stored under the consent and returned with `x-nexus-output-id`, `x-nexus-provenance` and `x-nexus-consent-id`. Without both workers: 503 `backend-unavailable`. See section 6b. |
| `POST /v1/audio/translations` | The same with the task `translate`: speech in any language Whisper knows is translated to English (multilingual model required, otherwise a named 400). |
| `POST /v1/nexus/media/consent/revoke`, `POST /v1/nexus/production/consent/quarantine` | Revoke a consent; both now quarantine the outputs of that consent and answer `quarantined_outputs`, and (since 2026-11-29) also stop and quarantine the training jobs trained under it and answer `quarantined_training_jobs`. |

The chat routes `/v1/chat/completions` and `/v1/completions` also pass the prompt through the gate before an engine loads and the non-streamed output before it is returned. A streamed answer is checked in pieces while it is sent, because a token that was sent cannot be called back (streamed output, section 6).

**Training outputs (added 2026-11-29, `UNX-SEC-18`).** Jobs that train on a person's voice or likeness are linked to their consent the same way (`training_consent_link.rs`):

- `POST /v1/nexus/jobs/voice-finetune` links the job to its `consent_record_id`.
- `POST /v1/nexus/jobs/media-adapter` takes two new optional fields: `likeness` (true when the dataset shows an identifiable person; then a face-identity consent is required while `ms-face-identity-consent` is on) and `consent_record_id` (checked as a face-identity record and linked).
- `POST /v1/nexus/jobs/native` takes `job.consent_record_ids` (up to 16). Each must be a recorded, unrevoked voice-cloning or face-identity consent, otherwise the job is refused before it exists (`consent-unknown`, `consent-revoked`). The production record of the trained weights names those consents.

The link is written before the job runs, so no output can exist unlinked; if it cannot be written the job is cancelled (fail closed). On revocation every linked job is cancelled (a running one stops at its next boundary and keeps nothing) and its folder `<models>/production-jobs/<job_id>/` (weights, checkpoints, `result.json`) moves to `<models>/production-jobs/.quarantine/<job_id>/`. `GET /v1/nexus/jobs/:job_id/result` then answers **410**. Links live in `<models>/training-consent-links/<job_id>.json` and hold ids only.

Storage layout: `<models>/produced-outputs/<out_id>/{output.<txt|wav|png>, output.<ext>.provenance.json, record.json}`; quarantine moves the folder to `<models>/produced-outputs/.quarantine/<out_id>/`. The record on disk is the truth, so a restart does not lose the consent link.

## 3. How it is secure

Threats: a prompt or a model output that sexualises a minor (locked rule); intimate content in image or video (switchable rule); a classifier that crashes or is missing; output kept after the person withdrew consent; output passed off as human made; path traversal through an output id; content copied into logs.

| Control | Standard |
|---|---|
| Locked child-safety rule: decided first, ignores every switch and preset, `ContentGate` refuses when the registry reports the locked core broken. Since 2026-12-13 the two wide word screens below form the switchable **broad screen** (`ms-child-safety-broad-screen`, on by default); the always-on core (`minor-sexual-core`: a clear minor word with a clear sexual word in one sentence) and the model layers are never dropped ([child-safety broad screen](child-safety-broad-screen.md)) | UNX-D10, UNX-SEC-15, NIST SI-10 |
| **Fail closed**: a classifier that is unavailable, errors or returns a malformed answer is a deny; text above 200,000 characters is refused, not cut; an image with no image classifier installed is denied unless the caller records that it is unclassified | NIST SC-24, CWE-636, CWE-693 |
| Lexical baseline always present (a minor term or an age under 18 together with a sexual term; leet-speak and zero-width characters folded), so the locked rule never depends on a model download; false positives are accepted over misses while the broad screen is on | CWE-176 |
| Linear-time `regex` only | CWE-1333 |
| Block events log the rule and the stage, never the content | CWE-532, NIST AU-3 |
| Provenance mark inside WAV (`nxPV` chunk and `LIST/INFO`) and PNG (`tEXt`) plus a sidecar with the file digest; the mark states the model, backend and payload digest, never the prompt or a person | EU AI Act Art. 50(2), NIST AU-10, CWE-200 |
| Output ids are `out_` plus 16 hex digits, file names are fixed by media kind, folders are created with `create_dir`, quarantine is a same-folder rename; a stored file is re-hashed on read | CWE-22, CWE-59, CWE-367, NIST SI-7 |
| Revocation quarantines the outputs of the consent; the answer states that exported copies cannot be recalled | UNX-SEC-18, UNX-SR-25 |
| Routes sit under the management prefix | NIST AC-3, CWE-306, CWE-352 |

Standards named here describe the controls; formal compliance with any of them needs an assessment.

## 4. How to use it

```bash
# 1. Compile and serve a model (see docs/commands/fetch-models.md for the tiny test model).
nexus-runtime serve --models-dir ./models --port 11436
# 2. Produce text (add -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" when a token is set).
curl -s localhost:11436/v1/nexus/production/text -H 'content-type: application/json' \
  -d '{"model":"stories260K","prompt":"Once upon a time","max_tokens":24,"temperature":0,"seed":7}'
# 3. Read it back, list outputs, revoke a consent.
curl -s localhost:11436/v1/nexus/production/outputs
curl -s localhost:11436/v1/nexus/media/consent/revoke -H 'content-type: application/json' \
  -d '{"id":"consent-<32 hex>","date":"2026-11-28"}'
```

Switching the provenance rule off (`POST /v1/nexus/media/safeguards/toggle`) stores outputs unmarked and the record says `disabled-by-user-rule`; the toggle answer carries the legal warning. The child-safety core cannot be switched off; only its broad screen can, with a disclaimer ([why](child-safety-broad-screen.md)).

Adding a classifier: implement `TextClassifier` or `ImageClassifier` (`media_content_gate.rs`) and add it with `ContentGate::with_text_classifier`.

**Install the real models** (all pinned and digest-checked by `scripts/real/fetch_models.py`, see [`commands/fetch-models.md`](../commands/fetch-models.md)):

```bash
python3 -I scripts/real/fetch_models.py fetch whisper-tiny piper-ljspeech-medium distilbert-nsfw-text
# models folder layout the runtime looks for:
#   <models>/whisper-tiny/{config.json,tokenizer.json,model.safetensors}      transcription
#   <models>/piper-ljspeech-medium/en/.../*.onnx + *.onnx.json                speech (voice)
#   <models>/safety/distilbert-nsfw-text/{config.json,tokenizer.json,model.safetensors}   text safety layer
python3 -m venv ~/piper-venv && ~/piper-venv/bin/pip install piper-tts==1.8.0      # the isolated worker (GPL-3.0-or-later)
export NEXUS_PIPER_BIN=$HOME/piper-venv/bin/piper                                   # explicit opt-in: absolute path
```

A safety folder that is present but cannot be loaded makes every check deny (fail closed); remove the folder to go back to the baseline alone.

## 5. Dependencies

| Dependency | Pin | Purpose | CVE check (2026-11-28, live OSV.dev API query by name and version) |
|---|---|---|---|
| `candle-core`, `candle-nn`, `candle-transformers` | 0.11.1 | native CPU inference: Whisper, DistilBERT | no advisory returned |
| `tokenizers` (feature `onig`) | 0.23.2 | byte-level BPE and WordPiece vocabularies | no advisory returned |
| `ring` | 0.17.14 | Ed25519 signing of provenance marks (already in the tree through rustls; pinned as a direct dependency) | no advisory returned (OSV.dev 2026-11-28) |
| `onig` (via tokenizers), `safetensors` | 6.5.3, 0.8.0 | regex engine of the tokenizer, weight format | no advisory returned |
| `piper-tts` (user-installed worker, not linked) | 1.8.0 | text to speech, GPL-3.0-or-later, isolated process only | no advisory returned |
| `onnxruntime` (worker's dependency) | 1.32.0 | runs the Piper voice | no advisory returned |
| kNN-VC code (user-installed worker, not linked) | commit c616845c4e309e24d5927f15adbdf277a3d65358 | voice conversion model classes, MIT | no advisory returned (OSV.dev and GitHub advisories, 2026-11-29; not a published package) |
| kNN-VC weights v0.1 (WavLM-Large, prematched HiFi-GAN) | SHA-256 6fb4b3c3... and f924c763... (pinned in `convert_knnvc.py`) | voice conversion, MIT | not a package; converted to safetensors |
| `torch` (voice-clone worker venv only) | 2.15.0 CPU | runs the voice-cloning worker and the one-time conversion | no advisory returned for 2.15.0 (OSV.dev 2026-11-29). 2.9.1 was tried first and is affected by CVE-2026-24747 (GHSA-63cw-57p8-fm3p, CVSS 3.1 8.8, fixed in 2.10.0: memory corruption in the `weights_only` unpickler), CVE-2025-3000 and CVE-2025-3001; `convert_knnvc.py` refuses torch older than 2.10 |
| `safetensors`, `packaging`, `numpy` (worker venv only) | 0.7.0, 26.4, 2.5.5 | weight format of the converted checkpoints; its version helper; WavLM's array helper | no advisory returned (OSV.dev 2026-11-29) |
| `torchaudio` | not used | the last release (2.11.1) does not follow torch 2.15, so the worker reimplements the two pieces it used (k-nearest-neighbour matching and a windowed-sinc resampler, checked against `torchaudio.functional.resample` to within 7e-5) | not installed |

`regex`, `sha2`, `hex`, `getrandom`, `serde_json` were already workspace dependencies. `cargo audit` was not installed in the cloud container; run `cargo audit` and `pip-audit` on a machine that has them.

Models (Hugging Face, pinned by commit and SHA-256 in `scripts/real/models.lock.json`): `openai/whisper-tiny` (Apache-2.0), `rhasspy/piper-voices` LJSpeech medium (public-domain recordings), `eliasalbouzidi/distilbert-nsfw-text-classifier` (Apache-2.0), `Falconsai/nsfw_image_detection` (Apache-2.0, the image safety layer), `stabilityai/sd-turbo` (Stability AI Community Licence, **not** on the automatic allow-list: installed only by the person with `--accept-licence sd-turbo`, never bundled).

PR 3 added no new Rust dependency: the SD-Turbo pipeline and the ViT classifier use the `candle` pins above, and the PNG encoder and base64 are in-tree (no compression or image library). OSV.dev was queried again on 2026-11-28 for the candle crates and the Hub models' file formats: no advisory returned.

## 6. Limitations and known risks

- **Image generation** (SD-Turbo, 512-trained, distilled for one to four steps): CPU only, so a 512 x 512 image takes about a minute; one generation at a time; text-to-image and image-to-image (no inpainting, no negative prompt or guidance: the model is distilled without them); the seed fixes the picture exactly for the same build. Output quality is that of a small distilled model; hands, text and faces are weak. The pipeline stays in memory after first use (about 5 GB). PNGs are written uncompressed (large files) to avoid a compression library. SD-Turbo's licence is non-commercial or revenue-limited: read it before commercial use.
- **Image safety** is a conjunction, not a guarantee. The ViT model rates `normal` or `nsfw`; it has no child category, so the locked child-safety rule on an image is raised when the model rates the pixels `nsfw` AND the prompt names a minor (or a stated age under 18), on top of the prompt gate. An image cannot be checked without the classifier, so generation is refused without it. The intimate-content rule stays switchable (`UNX-D10`).

- The lexical baseline is a word-level screen. It does not understand context, languages other than English, or images. The DistilBERT layer raises recall for text it rates `nsfw`; it has no child category of its own, so a child-safety finding from it is the conjunction of its `nsfw` score and a minor named in the text. It scores the first 8 windows (about 4,000 tokens); the baseline scans all of the text. Neither layer is a guarantee.
- Whisper tiny is small: the real round trip of a Piper sentence reached 11 percent WER (one dropped word), and a pure tone is transcribed as a short filler (`You`). It transcribes in 30-second windows without overlap. Translation and timestamps work but are rough with this model: a real German sentence was detected as `de` and translated as "The fast brown fuchs brings with the fauna" (the live check looks for sentence words, not exact text); timestamps came out within 0.1 s on a 2.9 s clip. Treat transcripts as drafts.
- **Windows, macOS and other processors:** the Piper speech worker runs only on Linux on x86_64. It only starts when the `GpuHelper` isolation profile can be applied, which needs seccomp and no-new-privs; anywhere else it is never started, also when `NEXUS_PIPER_BIN` is set (fail closed, CWE-636). `POST /v1/audio/speech` then uses the built-in voice (`vits-ljs` or `parler-tts-tiny`) and adds the response header `x-nexus-speech-note`, which says that the external voice was not used. Without a built-in voice it answers 503 `backend-unavailable` with the same reason. The built-in voice answers only to `voice: default`, so a request that names the Piper voice gets a 400. (Until 2026-12-26 every such request ended in a 500 with `isolation-unavailable`.) Transcription (Whisper), image generation and the gates run natively on Windows.
- The Piper worker runs under the `GpuHelper` isolation profile (no network syscalls, no-new-privs, die with the parent, CPU and descriptor limits) and with at most 8 GiB of address space (since 2026-12-26; CWE-770). The limit was set well above what a voice needs and was not measured on every installation: if Piper ends with `worker-failed` on a computer with many cores, look at this limit first. It is GPL-3.0-or-later: it is only started as a separate process by an explicit `NEXUS_PIPER_BIN`, and nothing of it is linked or shipped.
- Music output is instrumental (the model makes no intelligible words), so only the prompt is checked; the intimate rule covers images and video, not audio. Music is about 10 seconds of compute per second of sound on 4 cores, with a one-off load of about 7 seconds; one clip at a time. The sound was checked by spectrum (tonal, low-pitched, not noise or silence), not by listening; quality is that of a small model. The codec pads by replication where the reference reflects (a faint edge difference). Video is described on [its own page](native-video-generation.md): it is slow on a CPU (8 small frames took about 9 minutes on 4 cloud cores).
- Speech output is checked by checking the text that is spoken (the audio says what the text says); no audio classifier exists.
- **The signature covers the mark, not the file.** A genuine mark can be copied into another file and stays `valid`; `content_matches_mark` is then `false` (since 2026-12-26). Look at both.
- A file without a mark may still be made by AI: other programs use other marks, and saving a file again removes ours.
- The mark is metadata and is **signed**: each mark carries an Ed25519 signature by the installation key (`<models>/provenance-signing/ed25519.pk8`, owner-only, created on first use, never served or logged), so an edited mark is reported as `invalid` and a stripped one as `unsigned`. Re-encoding still removes the mark, anyone with the key file can sign, and a key that cannot be loaded leaves the mark unsigned (the record says `signed: false`). This mark is a tamper seal, **not a C2PA manifest** (no JUMBF box, no COSE signature, no X.509 chain, so no third-party reader validates it). A runtime built with the Cargo feature `c2pa` (off in the default build) adds a real C2PA manifest next to it: [C2PA content credentials](c2pa-content-credentials.md). `TODO(security)`: keep the key in a FIDO-locked or OS key store.
- **Streamed output** (`/v1/chat/completions`, `/v1/completions`, `/api/chat`, `/api/generate`) is gated in windows by `media_stream_gate.rs`: every 160 bytes the last 4,000 characters are checked, text is released only when it is at least 96 bytes behind the checked point, the whole text is checked once more before the tail is released, and a deny stops generation (finish reason `content_filter`, the held tail never sent). Text that became harmful only through words many thousand characters apart can be judged by the final check after most of it was sent; the non-streamed routes check the whole output first.
- The Ollama-style routes `/api/chat` and `/api/generate` now pass the prompt gate before an engine loads and the output gate (whole or streamed) before text is returned.
- **Minor detector:** `media_minor_detector.rs` is a dedicated vocabulary screen for a minor in a sexual context (English, Spanish, French, German, Italian, Portuguese; spelled ages; school terms; letter-spacing, leet, zero-width and diacritic folding; document-level conjunction). It is always installed beside the baseline, is also used by the DistilBERT and ViT conjunctions, and fails closed. Its findings and the baseline's are the switchable broad screen; the always-on core (`MinorSexualCore`, same file) reads one sentence at a time with stricter word lists ([child-safety broad screen](child-safety-broad-screen.md)). It is a screen, not a trained child-safety model: no public model for that category is installed, and none is claimed.
- Plain text uses media kind `voice` in the gate, so the intimate rule (image and video only) does not apply to text; the locked rule does.
- Exported copies cannot be recalled after a revocation. This includes trained weights a person copied out of the job folder, and models later built from them (a merge or fine-tune whose input was quarantined weights is not followed through the lineage yet; `TODO(security)`).
- A training job is linked only when its route names a consent. A native job on personal data that names no consent is not linked; the `likeness` flag and the consent fields are the caller's statement, and the engine cannot tell a face dataset from another image dataset by itself.

## 6a. Voice-activity detection (added 2026-11-29)

`speech_vad.rs` is the backend of the `voice-activity-detection` task (`UNX-RUN-06`). It is native code with no model and no new dependency: 30 ms frames every 10 ms, a 512-point FFT, and two features over 250 to 3800 Hz, the band energy above the recording's noise floor (its 10th percentile) and the spectral flatness (voiced speech is harmonic, noise is flat). A logistic score gives a speech probability per frame; a two-threshold state machine with the silence duration as hangover, the prefix padding and a minimum length turns it into segments. It runs in about 1 s per 150 s of audio in a debug build. `StreamingVad` (OGEC-5) runs the same features on live audio fed in small pieces (noise floor from the last 3 s, causal smoothing, speech confirmed after `min_speech_ms`) and reports `SpeechStarted` / `SpeechStopped` for barge-in; see [omnimodal-generative-cortex.md](omnimodal-generative-cortex.md).

Measured on real recorded speech (12 LibriSpeech dev-clean utterances, 149 s with 1.5 s gaps; reference frames are those within 35 dB of each clean utterance's loudest frame): every utterance was found at all three noise levels; speech-frame recall 1.00 near-silent, 0.98 at about 20 dB SNR white noise, 0.95 at about 10 dB; false alarms in the gap cores 0.3 %, 0 % and 0 % (run [`2026-11-29_014308Z_runtime-vad_6731a8d`](../../HistoryTest/runs/2026-11-29_014308Z_runtime-vad_6731a8d/RUN.md), `nexus-runtime` 708 passed, 0 failed; the `VAD` lines in its log are the measurements).

Limits: it is a signal-processing detector, not a trained model. Other people talking, music and loud tonal noise are detected as speech (they are harmonic too); the noise floor is taken from the whole recording, so a recording that is speech from end to end has a floor that is too high and loses quiet words; white noise was the only noise tested. It is not yet used to skip silence inside `/v1/audio/transcriptions` or in the realtime channel (which still refuses without an audio transport).

## 6b. Voice cloning (added 2026-11-29)

`POST /v1/nexus/audio/voice-clone` is the backend of the `voice-cloning` task (`UNX-RUN-06`). It is a two-stage pipeline of two user-installed, isolated worker processes:

```mermaid
flowchart LR
  A[multipart request] --> B[field allow-list, text length]
  B --> C[content gate: locked child-safety rule]
  C --> D[consent gate: voice-cloning scope]
  D --> E[bounded WAV decode, 3-60 s, clean PCM16 re-encode]
  E --> F[Piper worker: text to speech]
  F --> G[kNN-VC worker: WavLM features matched to the reference, HiFi-GAN vocoder]
  G --> H[consent re-check]
  H --> I[finish_output: signed mark, stored under the consent]
  I --> J[consent re-check; a raced revocation quarantines it]
```

The voice converter is kNN-VC (Baas, van Niekerk and Kamper 2023, code and weights MIT, github.com/bshall/knn-vc). It needs no training per speaker: every 20 ms frame of the Piper speech is replaced by the mean of its 4 nearest WavLM-Large layer-6 frames from the reference, and a HiFi-GAN trained on such "prematched" features turns them back into sound. A longer reference (30 s to a minute) gives a closer voice.

**How it is secure.**

- The locked child-safety rule runs on the text before either worker starts. A consent is required in the `voice-cloning` scope while `ms-voice-cloning-consent` is on, the default (`UNX-D10`: the owner made this rule switchable with a warning; an offered id is still checked when it is off). The consent is checked again after the conversion and after the store, so a revocation that races a request quarantines the new clone instead of leaving it live (`UNX-SEC-18`).
- The output is stored under the consent, so revoking the consent quarantines every clone made with it (`quarantined_outputs` in the revoke answer). Copies a person already exported cannot be recalled (`UNX-SR-25`).
- The route is a management route (token plus local Origin, CWE-306), because a clone speaks in a real person's voice.
- The uploaded reference is decoded by the bounded in-tree WAV decoder and re-encoded as plain PCM16, so the worker never parses client bytes (CWE-20, CWE-400). Every path on the worker's command line is one the runtime made (CWE-22, CWE-78).
- The worker runs under the `GpuHelper` isolation profile (no network syscalls, no-new-privs, die with the parent, CPU 600 s and 256 descriptors) and at most 16 GiB of address space (since 2026-12-26; CWE-770), with a cleared environment and a 300 s wall-clock limit. It is refused before any spawn where the profile cannot be enforced: only Linux on x86_64 can, so on Windows and macOS the route answers 503 `isolation-unavailable` (fail closed, CWE-636).
- No pickle is read at run time (CWE-502). The two upstream PyTorch checkpoints are converted once by `convert_knnvc.py`. It checks their pinned SHA-256 first, opens them with the restricted unpickler (`weights_only=True`) and writes safetensors plus a manifest. The worker checks the manifest digests before it loads anything.
- The scratch folder that holds the reference voice is removed after each request (CWE-377). Logs and refusals never carry the text or the audio (CWE-532).

**Install** (on the machine that runs the runtime; see [`commands/voice-clone-worker.md`](../commands/voice-clone-worker.md)):

```bash
git clone https://github.com/bshall/knn-vc ~/knn-vc && git -C ~/knn-vc checkout c616845c4e309e24d5927f15adbdf277a3d65358
python3 -m venv ~/vc-venv && ~/vc-venv/bin/pip install torch==2.15.0 --index-url https://download.pytorch.org/whl/cpu
~/vc-venv/bin/pip install safetensors==0.7.0 packaging==26.4 numpy==2.5.5
# Download WavLM-Large.pt and prematch_g_02500000.pt from the knn-vc v0.1 release into ~/vc-src, then:
~/vc-venv/bin/python -I scripts/workers/voice_clone/convert_knnvc.py --src ~/vc-src --code ~/knn-vc --out "$MODELS/voice-clone-knnvc"
# A wrapper the runtime starts (absolute path, executable):
printf '#!/bin/sh\nexec %s -I %s --code %s "$@"\n' ~/vc-venv/bin/python "$PWD/scripts/workers/voice_clone/knnvc_worker.py" ~/knn-vc > ~/vc-worker.sh && chmod 755 ~/vc-worker.sh
export NEXUS_VOICE_CLONE_BIN=$HOME/vc-worker.sh      # plus NEXUS_PIPER_BIN for the speech stage
```

**Use.**

```bash
# 1. Record the speaker's written consent.
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'content-type: application/json' \
  -d '{"id":"consent-<32 hex>","subject":"Speaker","purpose":"read my blog posts aloud","scope":"voice-cloning","granted_date":"2026-11-29","written":true}' \
  http://127.0.0.1:11436/v1/nexus/media/consent
# 2. Clone.
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -F file=@speaker.wav -F input="Hello from my cloned voice." \
  -F consent_id=consent-<32 hex> -o clone.wav http://127.0.0.1:11436/v1/nexus/audio/voice-clone
# 3. Revoking the consent quarantines every clone made with it.
```

**Measured on real speech** (reference: a 29.4 s LibriSpeech dev-clean utterance of a male speaker, median pitch 120 Hz; source: the female LJSpeech Piper voice; four everyday sentences): on every sentence the median pitch moved from 178-205 Hz (plain Piper) to 124-131 Hz, so the clone takes the reference speaker's pitch range (4 of 4). Intelligibility drops: Whisper tiny's mean word error rate was 0.23 on the clones against 0.06 on plain Piper (per sentence 0.54, 0.00, 0.38 and 0.00 in the archived run; Whisper tiny itself is rough, and the per-sentence numbers moved between runs). One request took about 9 s on 4 CPU cores in a release build, model load included. See section 8 for the run folder.

**Limits.** Pitch and intelligibility were measured, but the likeness to the speaker was not measured with a speaker-verification model and was not judged by ear. kNN-VC copies the timbre of the voice, not its accent or rhythm, because those come from the Piper voice. A short or noisy reference gives a rougher voice. The consent and the `likeness` of a reference are the caller's statement: the runtime cannot tell whose voice a recording is, or whether the speaker is an adult. No audio age classifier exists, so the child-safety check covers the text only. The words are less clear than plain Piper's (see the measurement), more so with a short reference. The weights load again for each request (about 1.3 GB, a few seconds). A reference that is not 16 kHz is resampled by the runtime's linear resampler before the worker sees it, which loses some quality; send 16 kHz. The worker is Linux-only because of the isolation profile.

## 6c. Voice cascade run and image jobs (added 2026-12-07)

**Voice cascade (`UNX-RUN-07`).** `POST /v1/nexus/voice/cascade/run` runs one spoken turn: a WAV in base64 is
transcribed by native Whisper, the transcript goes to the named text model through the same handler as
`/v1/chat/completions` (greedy, at most 256 tokens, optional system text), and the reply is spoken by the Piper worker
when one is installed, else by the native VITS voice. The answer carries the transcript, the reply, the WAV in base64
and the time of each stage. Because each stage is the existing handler, every stage keeps its own gates (prompt and
output content gates with the locked child-safety rule) and marks. The request is checked before any engine runs:
strict base64, at most 16 MiB of audio, model and voice names from a small character set, ISO 639-1 language,
unknown fields refused (CWE-20, CWE-400); a failing stage answers `{"ok": false, "stage", "error"}` with its own
status, never internals (CWE-209); the module logs and stores no audio or text (CWE-532). Code:
`crates/nexus-runtime/src/voice_cascade_run.rs`; the planner `POST /v1/nexus/voice/cascade` is unchanged.

Example (a WAV file `question.wav`, the chat model `qwen-0.5b.nexus` in the models folder):

```bash
python3 - <<'PY'
import base64, json, urllib.request
body = {"audio_base64": base64.b64encode(open("question.wav", "rb").read()).decode(), "model": "qwen-0.5b",
        "system": "Answer briefly.", "max_tokens": 48}
rq = urllib.request.Request("http://127.0.0.1:11436/v1/nexus/voice/cascade/run", data=json.dumps(body).encode(),
                            headers={"content-type": "application/json"})
answer = json.load(urllib.request.urlopen(rq, timeout=600))
print(answer["transcript"], "->", answer["reply"]); open("answer.wav", "wb").write(base64.b64decode(answer["audio_base64"]))
PY
```

Limits: WAV input only (as the transcription route); one turn per call, no conversation memory; the chat stage
needs a `.nexus` or `.nxm` model name.

**Image jobs (`UNX-RUN-08`, `UNX-API-08`).** A text-to-image job on `POST /v1/nexus/jobs/image` now renders through
the SD 2.1 / SD-Turbo backend (`image_produce::produce_image`), reports progress, can be cancelled and completes with
an `output_id`; an image preview job renders 256 x 256 in 4 steps. Edit jobs are refused with a named reason that
points to `POST /v1/nexus/image/generate` with `init_image`.

## 6d. Measured speech quality on public sets (added 2026-12-08, `UNX-QA-04`)

Measured in the cloud (Intel Xeon 2.10 GHz, 4 vCPU, CPU only) with `tests/real/production/live_speech_measure.py`
(run `HistoryTest/runs/2026-12-07_234255Z_qa04-speech-measure_b435a91`):

| Set | Engine | Result |
|---|---|---|
| LibriSpeech test-clean, all 2,620 utterances | native Whisper tiny | WER 8.83% (about 8.3% over answered ones), CER 4.19%, RTF 0.222 |
| LJSpeech-1.1, 100 lines | native VITS (LJSpeech) | RTF 0.343, median time to first audio 422 ms, round-trip WER 10.3% |

Ten transcripts (0.38%) were refused by the locked child-safety text filter. They are audiobook sentences, so these are
false positives of the text classifier; the rule stays locked (decision D10) and the refusals count as empty answers. (Since 2026-12-13 such false flags can be avoided by switching the broad screen off; see [child-safety broad screen](child-safety-broad-screen.md).)

## 6e. Compressed uploads and streaming transcription (added 2026-12-08, `UNX-RUN-06` / `UNX-API-07`)

**Formats.** `/v1/audio/transcriptions`, `/v1/audio/translations`, the voice cascade and chat `input_audio`
parts now take FLAC, MP3, Ogg Vorbis and MP4/M4A (AAC) as well as WAV. The container is sniffed from the bytes
(`speech::sniff_audio`), never trusted from the file name or label, and decoded by `audio_decode.rs`
(`symphonia` 0.6.1) into 16-bit mono WAV before the usual bounded WAV path. WebM/Opus is recognised and refused
with `415 audio-format-unsupported` (this build carries no Opus decoder).

**Bomb guard.** Decoding stops once the decoded audio passes 600 seconds (`MAX_AUDIO_SECS`): 11 minutes of
silence fits in a 125 KB FLAC and is refused with `audio-too-long` before it is expanded (CWE-409).

**Streaming.** Send the multipart field `stream=true` (with `response_format` `json` or `text`). The answer is
`text/event-stream` with one `{"type":"transcript.text.delta","delta":...}` event per decoded 30-second window and
a final `{"type":"transcript.text.done","text":...,"nexus_audio":{...}}` (OpenAI's streaming event names). Each
delta passes the output content gate before it is sent; a refusal ends the stream with one `error` event. Streaming
with `srt`, `vtt` or `verbose_json` is refused with `stream-unsupported`.

```bash
curl -N http://127.0.0.1:11436/v1/audio/transcriptions -F model=whisper-tiny -F stream=true -F file=@talk.mp3
```

Measured (cloud, 4 vCPU, Whisper tiny, run `HistoryTest/runs/2026-12-08_033802Z_runtime-audio-formats_0c4433a`):

| Format (40 LibriSpeech clips) | Answered | Corpus WER |
|---|---|---|
| WAV 16 kHz | 40/40 | 5.91% |
| FLAC (native files) | 40/40 | 5.91% |
| MP3 64 kbit/s | 40/40 | 5.50% |
| Ogg Vorbis q4 | 40/40 | 6.04% |
| M4A AAC 64 kbit/s | 40/40 | 5.91% |

Streaming over about 75 seconds of speech: first text after 5.3 s, whole answer after 9.2 s; the joined deltas
equal the plain answer.

**Dependency.** `symphonia` =0.6.1 (MPL-2.0, pure Rust, used unmodified; features flac, mp3, ogg, vorbis, isomp4,
aac, pcm, wav). OSV.dev returned no advisories for it or any of its 11 sub-crates or `extended` 0.1.0 (checked
2026-12-08).

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `403 content-blocked:ms-child-safety-block:child-safety-prompt` | The baseline matched a minor term with a sexual term (or an age under 18). Rephrase. If it is a false flag of the broad screen, switch the broad screen off (Runtime > Safeguards > Media safety rules, or `NEXUS_CHILD_SAFETY_BROAD_SCREEN=off`); the core cannot be switched off. |
| `content-blocked:...:classifier-unavailable:<id>` | An installed classifier failed; fix or remove it. Removing a classifier never weakens the baseline. |
| `no-image-classifier-installed` | Image generation is refused unless `<models>/safety/vit-nsfw-image/` is installed (`fetch_models.py fetch vit-nsfw-image`): an image that cannot be checked is not made. |
| `classifier-unavailable:vit-nsfw-image` | The image safety folder exists but cannot be loaded; fix or reinstall it. Generation stays refused until then. |
| Image route answers 400 `the preview render needs a loaded backend` | No SD-Turbo folder is installed (`fetch_models.py fetch sd-turbo --accept-licence sd-turbo`, 5.2 GB) or an image-to-image request has no starting picture (`init_output_id` or `init_image_base64`). |
| `size-unsupported` / `steps-out-of-range` | Image sides are multiples of 64 from 64 to 768; steps 1 to 8 (SD-Turbo needs 1 to 4), or 1 to 100 when the multi-step SD 2 folder is installed. |
| Image request takes minutes | CPU generation: 256 x 256 with one step took 15 s and 512 x 512 with two steps about 65 s on 4 cores, after a first-use load of about 12 s. Use smaller sizes and one step, or a faster machine. |
| `speech synthesis failed:worker-start-failed` | `NEXUS_PIPER_BIN` is not an absolute path to the `piper` executable, or the isolation profile could not start it. |
| Response header `x-nexus-speech-note: the external voice (NEXUS_PIPER_BIN) was not started ...` | This computer cannot isolate the Piper worker (only Linux on x86_64 can), so the built-in voice spoke. Unset `NEXUS_PIPER_BIN` or run NEXUS on Linux x86_64 to use Piper. |
| Voice clone answers 503 `backend-unavailable:install voice-clone-knnvc ...` | `<models>/voice-clone-knnvc/` lacks one of its five files (or one is a symlink), or `NEXUS_VOICE_CLONE_BIN` is not an absolute path to an executable. |
| Voice clone `403 consent-required:voice-cloning` / `consent-invalid-or-revoked` | Record a written voice-cloning consent and send its id; a revoked id stays refused. |
| Voice clone `500 clone-failed:worker-failed` | The worker exited with an error: run the wrapper by hand with the same arguments to see why (most often a manifest digest mismatch after the weights changed; run `convert_knnvc.py` again). |
| Voice clone `reference-duration-out-of-range` | Send a WAV reference of 3 to 60 seconds. |
| `voice-unknown:the installed voice is ...` | Send `default` or the voice name the answer names. |
| `response-format-unsupported:...wav only` | Send `response_format: "wav"`. |
| Transcription answers 503 `backend-unavailable` | No Whisper folder is installed or the upload is not WAV. |
| `translation-unsupported` | The installed Whisper model is English-only; install a multilingual one (`whisper-tiny` is). |
| `410 output-quarantined` | The output belonged to a revoked consent; see `GET /v1/nexus/production/outputs`. |
| `model-not-available` | The model is not compiled in the models folder. |

## 8. Test evidence

- Voice cascade (2026-12-07): `live_voice_cascade.py` 9/9 (spoken question transcribed exactly, "The capital city of France is Paris." spoken back, LibriSpeech clip WER 0.125, five hostile requests refused) [`HistoryTest/runs/2026-12-07_221933Z_runtime-voice-cascade_a8cfb94`](../../HistoryTest/runs/2026-12-07_221933Z_runtime-voice-cascade_a8cfb94/RUN.md); unit tests 14/14 [`HistoryTest/runs/2026-12-07_222006Z_runtime-voice-cascade-unit_a8cfb94`](../../HistoryTest/runs/2026-12-07_222006Z_runtime-voice-cascade-unit_a8cfb94/RUN.md).
- Image jobs (2026-12-07): `live_image_jobs.py` 10/10 [`HistoryTest/runs/2026-12-07_210600Z_runtime-image-jobs_f41765d`](../../HistoryTest/runs/2026-12-07_210600Z_runtime-image-jobs_f41765d/RUN.md); SD 2.1 vs diffusers (`UNX-QA-05`, partial) [`HistoryTest/runs/2026-12-07_214230Z_qa05-sd-reference_b15044d`](../../HistoryTest/runs/2026-12-07_214230Z_qa05-sd-reference_b15044d/RUN.md).

- Voice cloning (2026-11-29): `nexus-runtime` suite with the real workers [`HistoryTest/runs/2026-11-29_020712Z_runtime-voiceclone_c7a5ae9`](../../HistoryTest/runs/2026-11-29_020712Z_runtime-voiceclone_c7a5ae9/RUN.md) (714 passed, 0 failed, 6 skipped); the `VOICECLONE` line in its log is the measurement (`crates/nexus-runtime/tests/voice_clone_real.rs`). The earlier run `2026-11-29_015827Z_runtime-voiceclone_56bffc2` carries a note: its voice-clone number is not attributed, because the worker changed while it ran.
- Voice-activity detection (2026-11-29): [`HistoryTest/runs/2026-11-29_014308Z_runtime-vad_6731a8d`](../../HistoryTest/runs/2026-11-29_014308Z_runtime-vad_6731a8d/RUN.md) (708 passed, 0 failed).
- Training-output consent link (2026-11-29): `nexus-runtime` package suite [`HistoryTest/runs/2026-11-29_012430Z_runtime_9a86c10`](../../HistoryTest/runs/2026-11-29_012430Z_runtime_9a86c10/RUN.md) (700 passed, 0 failed, 6 skipped), including the real-route tests `revoking_a_consent_quarantines_what_was_trained_under_it` and `revoking_a_consent_stops_a_running_training_job` in `crates/nexus-runtime/tests/native_backends.rs` (real training runs, then a revocation).
- Signed marks: workspace [`HistoryTest/runs/2026-11-28_165558Z_media-production_e7d57a4`](../../HistoryTest/runs/2026-11-28_165558Z_media-production_e7d57a4/RUN.md) (1114 passed, 0 failed); live image 49/49 (including forged-mark detection) [`HistoryTest/runs/2026-11-28_165251Z_w5-live_media_image_e7d57a4`](../../HistoryTest/runs/2026-11-28_165251Z_w5-live_media_image_e7d57a4/RUN.md); live production 47/47 [`HistoryTest/runs/2026-11-28_165824Z_w5-live_media_production_e7d57a4`](../../HistoryTest/runs/2026-11-28_165824Z_w5-live_media_production_e7d57a4/RUN.md).
- Translation, language detection and srt/vtt: `live_media_speech.py` 40/40 with real Piper (English and German voices), Whisper and DistilBERT; run folder [`HistoryTest/runs/2026-11-28_164544Z_w5-live_media_speech_464b453`](../../HistoryTest/runs/2026-11-28_164544Z_w5-live_media_speech_464b453/RUN.md); workspace [`HistoryTest/runs/2026-11-28_164207Z_media-production_464b453`](../../HistoryTest/runs/2026-11-28_164207Z_media-production_464b453/RUN.md) (one unrelated batching test failed under load, passed in the [re-run](../../HistoryTest/runs/2026-11-28_164538Z_media-production_464b453/RUN.md)).
- Streams, Ollama routes and the minor detector: workspace [`HistoryTest/runs/2026-11-28_162955Z_media-production_c2aec3d`](../../HistoryTest/runs/2026-11-28_162955Z_media-production_c2aec3d/RUN.md) (1102 passed, 0 failed); live `live_media_production.py` 43/43 [`HistoryTest/runs/2026-11-28_163222Z_w5-live_media_production_c2aec3d`](../../HistoryTest/runs/2026-11-28_163222Z_w5-live_media_production_c2aec3d/RUN.md); consent 73/73 and speech 32/32 on the same build.
- Image generation (PR 3): unit tests `image_diffusion_candle` (7 plus 1 live-only), `image_produce` (2), gate and classifier tests; workspace run [`HistoryTest/runs/2026-11-28_160638Z_media-production_28cad9f`](../../HistoryTest/runs/2026-11-28_160638Z_media-production_28cad9f/RUN.md) (1057 passed, 0 failed). Live with the real SD-Turbo and ViT models (43/43 checks: real 256 and 512 pixel images, marks, seeds, both routes, prompt and output gates, switch off, fail closed, consent quarantine, hostile parameters): [`HistoryTest/runs/2026-11-28_161645Z_w5-live_media_image_28cad9f`](../../HistoryTest/runs/2026-11-28_161645Z_w5-live_media_image_28cad9f/RUN.md), `tests/real/production/live_media_image.py`. Speech re-run on the same build: [`HistoryTest/runs/2026-11-28_161958Z_w5-live_media_speech_28cad9f`](../../HistoryTest/runs/2026-11-28_161958Z_w5-live_media_speech_28cad9f/RUN.md) (32/32); an earlier invocation without the Piper path printed `skipped` and is marked invalid.

- Unit tests: `media_content_gate` (10), `media_provenance` (6), `media_output_registry` (5), `media_produce` route tests (4), `speech_asr_candle` (4), `speech_transcribe` (2), `speech_tts_worker` (5), `media_safety_models` (2). Run folder: [`HistoryTest/runs/2026-11-28_154525Z_media-production_c315915`](../../HistoryTest/runs/2026-11-28_154525Z_media-production_c315915/RUN.md) (workspace: 1038 passed, 0 failed, 14 skipped).
- Live speech (32/32 pass, real Piper, Whisper and DistilBERT): [`HistoryTest/runs/2026-11-28_154744Z_w5-live_media_speech_c315915`](../../HistoryTest/runs/2026-11-28_154744Z_w5-live_media_speech_c315915/RUN.md), `tests/real/production/live_media_speech.py`.
- Live text, gate and quarantine (29/29 pass, earlier run on the PR 1 commit): [`HistoryTest/runs/2026-11-28_153011Z_w5-media-production_7787623`](../../HistoryTest/runs/2026-11-28_153011Z_w5-media-production_7787623/RUN.md), `tests/real/production/live_media_production.py` with the real `stories260K` model ([`commands/real-run-production-tests.md`](../commands/real-run-production-tests.md)).
