# Real media production, content gate, provenance mark and output quarantine

*Added 2026-11-28 (thread "Build real media production and content safeguards"); extended the same day with real speech, transcription and a model safety layer. Closes real-run findings W5-F6 and W5-F3 and closes W5-F12 for text, speech, transcription and image generation (video and audio generation follow); the same day it gained real image generation (SD-Turbo) and an image safety classifier (see [`qa/real-run/bug-ledger.md`](../qa/real-run/bug-ledger.md) `RRB-018`, `RRB-020`, `RRB-026`).*

## 1. Overview

Before this change no production route made real output and no safeguard rule saw content. This feature adds, in the `nexus-runtime` crate:

- a **content gate** (`media_content_gate.rs`) that every prompt and every output passes through, with a locked, fail-closed child-safety rule and the switchable intimate-content rule (`UNX-D10`);
- an **EU AI Act Article 50 provenance mark** (`media_provenance.rs`) written into every produced WAV and PNG and into a sidecar for every output;
- an **output registry** (`media_output_registry.rs`) that stores each output with a durable record linked to its consent, so that **revoking a consent quarantines its outputs** (`UNX-SEC-18`);
- a **production pipeline** (`media_produce.rs`) and the first real backend, text production through the existing runtime engine. Real **speech synthesis** (Piper, an isolated user-installed worker) and real **transcription** (Whisper run natively with `candle`) use the same pipeline, and a **DistilBERT text safety model** is the model layer of the gate. Real **image generation** (SD-Turbo run natively with `candle`) and a **ViT image safety classifier** complete the image path. Video and audio generation follow; until they land, the image and video routes still refuse honestly.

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
| `POST /v1/nexus/image/generate` | Real text-to-image (`task` `text-to-image`) when an SD-Turbo folder is installed: `prompt`, `width` and `height` (multiples of 64, 64 to 768, default 512), `steps` (1 to 8, default 1), `seed`, optional `consent_id`. The prompt passes the gate as an Image prompt, the pixels pass the output gate, the PNG is marked, stored and returned as `image_base64`. Without the model the honest refusal stays. Image-to-image (`task` `image-to-image`): add `init_output_id` (one of our own image outputs) or `init_image_base64` (a PNG, 8 MiB at most, 4096 per side; needs a face-identity `consent_id`), and `denoising_strength` (0.05 to 1.0, default 0.6). The starting picture is decoded with bounded in-tree code, fitted to the size and passes the output gate with the prompt before it is used. |
| `POST /v1/images/generations` | The OpenAI-shaped route onto the same pipeline (`n` 1 only, `size` `WxH`, `response_format` `b64_json` or `url`, plus `seed`, `steps`, `consent_id`). Without the model: 501 `backend-unavailable`. |
| `GET /v1/nexus/production/signing-key` | The public half of the installation's Ed25519 signing key (`alg`, `key_id`, `public_key`). The private key is never served. |
| `POST /v1/nexus/production/verify-output` | `{ "id": "out_..." }`: checks the stored file against its mark, sidecar and this installation's key (`signature` valid, unsigned, invalid or no-mark; `made_by_this_installation`; `sidecar_matches_file`). |
| `POST /v1/nexus/production/verify-file` | The raw bytes (at most 2 MB) of an exported WAV or PNG: reads the embedded mark and verifies its signature. |
| `POST /v1/nexus/production/safety-check` | Run the gate on a text (`text`, `media_kind` image, voice or video) and answer allow or deny; generates nothing. |
| `POST /v1/nexus/audio/generate` | Real text-to-music (`task` `text-to-audio`) with an installed MusicGen small folder: `prompt`, `duration_secs` (1 to 30, default 10), `seed`, `temperature` (0 to 2, default 1), `top_k` (1 to 500, default 250), optional `consent_id`. The prompt passes the gate (locked child-safety rule), the clip is a 32 kHz mono 16-bit WAV, signed and marked, stored and returned as `audio_base64`. Without the model the honest refusal stays. The weights are CC-BY-NC 4.0 (non-commercial): `fetch_models.py fetch musicgen-small --accept-licence musicgen-small`. |
| `POST /v1/audio/speech` | Real text to speech with the installed Piper voice (`response_format` must be `wav`; `voice` is `default` or the installed voice name). The text passes the gate first; the WAV is marked and stored. Without a worker and voice: the honest `backend-unavailable` refusal. |
| `POST /v1/audio/transcriptions` | Real transcription of a WAV upload (multipart or raw `audio/wav`) with an installed Whisper folder. `response_format` is `json`, `text`, `verbose_json` (with `segments` and the detected `language`), `srt` or `vtt`; an unset or `auto` language is detected on the first window. The transcript passes the gate, is marked and stored as a `.txt` output. Subtitle cue text cannot inject structure (`-->`, blank lines and control characters are removed). |
| `POST /v1/nexus/audio/vad` | Voice-activity detection (added 2026-11-29): a raw WAV body (`audio/wav`) or multipart with a `file` part; optional query `threshold` (0.05 to 0.95, default 0.5), `prefix_padding_ms` (0 to 2000, default 300), `silence_duration_ms` (50 to 5000, default 500), `min_speech_ms` (0 to 5000, default 120), the realtime `server_vad` names. Answers `report.segments` (`start_ms`, `end_ms`, `mean_probability`), `speech_ratio`, `noise_floor_db`. Nothing is stored. See section 6a. |
| `POST /v1/audio/translations` | The same with the task `translate`: speech in any language Whisper knows is translated to English (multilingual model required, otherwise a named 400). |
| `POST /v1/nexus/media/consent/revoke`, `POST /v1/nexus/production/consent/quarantine` | Revoke a consent; both now quarantine the outputs of that consent and answer `quarantined_outputs`, and (since 2026-11-29) also stop and quarantine the training jobs trained under it and answer `quarantined_training_jobs`. |

The chat routes `/v1/chat/completions` and `/v1/completions` also pass the prompt through the gate before an engine loads and the non-streamed output before it is returned. A streamed answer is gated on the prompt only, because a streamed token cannot be called back (limitation, section 6).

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
| Locked child-safety rule: decided first, ignores every switch and preset, `ContentGate` refuses when the registry reports the locked core broken | UNX-D10, UNX-SEC-15, NIST SI-10 |
| **Fail closed**: a classifier that is unavailable, errors or returns a malformed answer is a deny; text above 200,000 characters is refused, not cut; an image with no image classifier installed is denied unless the caller records that it is unclassified | NIST SC-24, CWE-636, CWE-693 |
| Lexical baseline always present (a minor term or an age under 18 together with a sexual term; leet-speak and zero-width characters folded), so the locked rule never depends on a model download; false positives are accepted over misses | CWE-176 |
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

Switching the provenance rule off (`POST /v1/nexus/media/safeguards/toggle`) stores outputs unmarked and the record says `disabled-by-user-rule`; the toggle answer carries the legal warning. The child-safety rule cannot be switched off.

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

`regex`, `sha2`, `hex`, `getrandom`, `serde_json` were already workspace dependencies. `cargo audit` was not installed in the cloud container; run `cargo audit` and `pip-audit` on a machine that has them.

Models (Hugging Face, pinned by commit and SHA-256 in `scripts/real/models.lock.json`): `openai/whisper-tiny` (Apache-2.0), `rhasspy/piper-voices` LJSpeech medium (public-domain recordings), `eliasalbouzidi/distilbert-nsfw-text-classifier` (Apache-2.0), `Falconsai/nsfw_image_detection` (Apache-2.0, the image safety layer), `stabilityai/sd-turbo` (Stability AI Community Licence, **not** on the automatic allow-list: installed only by the person with `--accept-licence sd-turbo`, never bundled).

PR 3 added no new Rust dependency: the SD-Turbo pipeline and the ViT classifier use the `candle` pins above, and the PNG encoder and base64 are in-tree (no compression or image library). OSV.dev was queried again on 2026-11-28 for the candle crates and the Hub models' file formats: no advisory returned.

## 6. Limitations and known risks

- **Image generation** (SD-Turbo, 512-trained, distilled for one to four steps): CPU only, so a 512 x 512 image takes about a minute; one generation at a time; text-to-image and image-to-image (no inpainting, no negative prompt or guidance: the model is distilled without them); the seed fixes the picture exactly for the same build. Output quality is that of a small distilled model; hands, text and faces are weak. The pipeline stays in memory after first use (about 5 GB). PNGs are written uncompressed (large files) to avoid a compression library. SD-Turbo's licence is non-commercial or revenue-limited: read it before commercial use.
- **Image safety** is a conjunction, not a guarantee. The ViT model rates `normal` or `nsfw`; it has no child category, so the locked child-safety rule on an image is raised when the model rates the pixels `nsfw` AND the prompt names a minor (or a stated age under 18), on top of the prompt gate. An image cannot be checked without the classifier, so generation is refused without it. The intimate-content rule stays switchable (`UNX-D10`).

- The lexical baseline is a word-level screen. It does not understand context, languages other than English, or images. The DistilBERT layer raises recall for text it rates `nsfw`; it has no child category of its own, so a child-safety finding from it is the conjunction of its `nsfw` score and a minor named in the text. It scores the first 8 windows (about 4,000 tokens); the baseline scans all of the text. Neither layer is a guarantee.
- Whisper tiny is small: the real round trip of a Piper sentence reached 11 percent WER (one dropped word), and a pure tone is transcribed as a short filler (`You`). It transcribes in 30-second windows without overlap. Translation and timestamps work but are rough with this model: a real German sentence was detected as `de` and translated as "The fast brown fuchs brings with the fauna" (the live check looks for sentence words, not exact text); timestamps came out within 0.1 s on a 2.9 s clip. Treat transcripts as drafts.
- **Windows:** the Piper speech worker is unavailable on Windows. It only starts when the `GpuHelper` isolation profile can be applied, which needs Linux (seccomp, no-new-privs); on Windows the answer is `isolation-unavailable` and the speech route keeps its honest refusal. This fails closed by design. Transcription (Whisper), image generation and the gates run natively on Windows.
- The Piper worker runs under the `GpuHelper` isolation profile (no network syscalls, no-new-privs, die with the parent, CPU and descriptor limits). It is GPL-3.0-or-later: it is only started as a separate process by an explicit `NEXUS_PIPER_BIN`, and nothing of it is linked or shipped.
- Music output is instrumental (the model makes no intelligible words), so only the prompt is checked; the intimate rule covers images and video, not audio. Music is about 10 seconds of compute per second of sound on 4 cores, with a one-off load of about 7 seconds; one clip at a time. The sound was checked by spectrum (tonal, low-pitched, not noise or silence), not by listening; quality is that of a small model. The codec pads by replication where the reference reflects (a faint edge difference). **Not built:** video generation (a single 512 px image already takes about a minute on this CPU, so video is not feasible there) and a C2PA manifest (the signed mark is a tamper seal, not C2PA).
- Speech output is checked by checking the text that is spoken (the audio says what the text says); no audio classifier exists.
- The mark is metadata and is **signed**: each mark carries an Ed25519 signature by the installation key (`<models>/provenance-signing/ed25519.pk8`, owner-only, created on first use, never served or logged), so an edited mark is reported as `invalid` and a stripped one as `unsigned`. Re-encoding still removes the mark, anyone with the key file can sign, and a key that cannot be loaded leaves the mark unsigned (the record says `signed: false`). This is a tamper seal, **not a C2PA manifest** (no JUMBF box, no COSE signature, no X.509 chain, so no third-party reader validates it). `TODO(security)`: keep the key in a FIDO-locked or OS key store and write a real C2PA manifest.
- **Streamed output** (`/v1/chat/completions`, `/v1/completions`, `/api/chat`, `/api/generate`) is gated in windows by `media_stream_gate.rs`: every 160 bytes the last 4,000 characters are checked, text is released only when it is at least 96 bytes behind the checked point, the whole text is checked once more before the tail is released, and a deny stops generation (finish reason `content_filter`, the held tail never sent). Text that became harmful only through words many thousand characters apart can be judged by the final check after most of it was sent; the non-streamed routes check the whole output first.
- The Ollama-style routes `/api/chat` and `/api/generate` now pass the prompt gate before an engine loads and the output gate (whole or streamed) before text is returned.
- **Minor detector:** `media_minor_detector.rs` is a dedicated vocabulary screen for a minor in a sexual context (English, Spanish, French, German, Italian, Portuguese; spelled ages; school terms; letter-spacing, leet, zero-width and diacritic folding; document-level conjunction). It is always installed beside the baseline, is also used by the DistilBERT and ViT conjunctions, and fails closed. It is a screen, not a trained child-safety model: no public model for that category is installed, and none is claimed.
- Plain text uses media kind `voice` in the gate, so the intimate rule (image and video only) does not apply to text; the locked rule does.
- Exported copies cannot be recalled after a revocation. This includes trained weights a person copied out of the job folder, and models later built from them (a merge or fine-tune whose input was quarantined weights is not followed through the lineage yet; `TODO(security)`).
- A training job is linked only when its route names a consent. A native job on personal data that names no consent is not linked; the `likeness` flag and the consent fields are the caller's statement, and the engine cannot tell a face dataset from another image dataset by itself.

## 6a. Voice-activity detection (added 2026-11-29)

`speech_vad.rs` is the backend of the `voice-activity-detection` task (`UNX-RUN-06`). It is native code with no model and no new dependency: 30 ms frames every 10 ms, a 512-point FFT, and two features over 250 to 3800 Hz, the band energy above the recording's noise floor (its 10th percentile) and the spectral flatness (voiced speech is harmonic, noise is flat). A logistic score gives a speech probability per frame; a two-threshold state machine with the silence duration as hangover, the prefix padding and a minimum length turns it into segments. It runs in about 1 s per 150 s of audio in a debug build.

Measured on real recorded speech (12 LibriSpeech dev-clean utterances, 149 s with 1.5 s gaps; reference frames are those within 35 dB of each clean utterance's loudest frame): every utterance was found at all three noise levels; speech-frame recall 1.00 near-silent, 0.98 at about 20 dB SNR white noise, 0.95 at about 10 dB; false alarms in the gap cores 0.3 %, 0 % and 0 % (run [`2026-11-29_014308Z_runtime-vad_6731a8d`](../../HistoryTest/runs/2026-11-29_014308Z_runtime-vad_6731a8d/RUN.md), `nexus-runtime` 708 passed, 0 failed; the `VAD` lines in its log are the measurements).

Limits: it is a signal-processing detector, not a trained model. Other people talking, music and loud tonal noise are detected as speech (they are harmonic too); the noise floor is taken from the whole recording, so a recording that is speech from end to end has a floor that is too high and loses quiet words; white noise was the only noise tested. It is not yet used to skip silence inside `/v1/audio/transcriptions` or in the realtime channel (which still refuses without an audio transport).

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `403 content-blocked:ms-child-safety-block:child-safety-prompt` | The baseline matched a minor term with a sexual term (or an age under 18). Rephrase; the rule cannot be switched off. |
| `content-blocked:...:classifier-unavailable:<id>` | An installed classifier failed; fix or remove it. Removing a classifier never weakens the baseline. |
| `no-image-classifier-installed` | Image generation is refused unless `<models>/safety/vit-nsfw-image/` is installed (`fetch_models.py fetch vit-nsfw-image`): an image that cannot be checked is not made. |
| `classifier-unavailable:vit-nsfw-image` | The image safety folder exists but cannot be loaded; fix or reinstall it. Generation stays refused until then. |
| Image route answers 400 `the preview render needs a loaded backend` | No SD-Turbo folder is installed (`fetch_models.py fetch sd-turbo --accept-licence sd-turbo`, 5.2 GB) or an image-to-image request has no starting picture (`init_output_id` or `init_image_base64`). |
| `size-unsupported` / `steps-out-of-range` | Image sides are multiples of 64 from 64 to 768; steps 1 to 8 (SD-Turbo needs 1 to 4). |
| Image request takes minutes | CPU generation: 256 x 256 with one step took 15 s and 512 x 512 with two steps about 65 s on 4 cores, after a first-use load of about 12 s. Use smaller sizes and one step, or a faster machine. |
| `speech synthesis failed:worker-start-failed` | `NEXUS_PIPER_BIN` is not an absolute path to the `piper` executable, or the isolation profile could not start it. |
| `voice-unknown:the installed voice is ...` | Send `default` or the voice name the answer names. |
| `response-format-unsupported:...wav only` | Send `response_format: "wav"`. |
| Transcription answers 503 `backend-unavailable` | No Whisper folder is installed or the upload is not WAV. |
| `translation-unsupported` | The installed Whisper model is English-only; install a multilingual one (`whisper-tiny` is). |
| `410 output-quarantined` | The output belonged to a revoked consent; see `GET /v1/nexus/production/outputs`. |
| `model-not-available` | The model is not compiled in the models folder. |

## 8. Test evidence

- Training-output consent link (2026-11-29): `nexus-runtime` package suite [`HistoryTest/runs/2026-11-29_012430Z_runtime_9a86c10`](../../HistoryTest/runs/2026-11-29_012430Z_runtime_9a86c10/RUN.md) (700 passed, 0 failed, 6 skipped), including the real-route tests `revoking_a_consent_quarantines_what_was_trained_under_it` and `revoking_a_consent_stops_a_running_training_job` in `crates/nexus-runtime/tests/native_backends.rs` (real training runs, then a revocation).
- Signed marks: workspace [`HistoryTest/runs/2026-11-28_165558Z_media-production_e7d57a4`](../../HistoryTest/runs/2026-11-28_165558Z_media-production_e7d57a4/RUN.md) (1114 passed, 0 failed); live image 49/49 (including forged-mark detection) [`HistoryTest/runs/2026-11-28_165251Z_w5-live_media_image_e7d57a4`](../../HistoryTest/runs/2026-11-28_165251Z_w5-live_media_image_e7d57a4/RUN.md); live production 47/47 [`HistoryTest/runs/2026-11-28_165824Z_w5-live_media_production_e7d57a4`](../../HistoryTest/runs/2026-11-28_165824Z_w5-live_media_production_e7d57a4/RUN.md).
- Translation, language detection and srt/vtt: `live_media_speech.py` 40/40 with real Piper (English and German voices), Whisper and DistilBERT; run folder [`HistoryTest/runs/2026-11-28_164544Z_w5-live_media_speech_464b453`](../../HistoryTest/runs/2026-11-28_164544Z_w5-live_media_speech_464b453/RUN.md); workspace [`HistoryTest/runs/2026-11-28_164207Z_media-production_464b453`](../../HistoryTest/runs/2026-11-28_164207Z_media-production_464b453/RUN.md) (one unrelated batching test failed under load, passed in the [re-run](../../HistoryTest/runs/2026-11-28_164538Z_media-production_464b453/RUN.md)).
- Streams, Ollama routes and the minor detector: workspace [`HistoryTest/runs/2026-11-28_162955Z_media-production_c2aec3d`](../../HistoryTest/runs/2026-11-28_162955Z_media-production_c2aec3d/RUN.md) (1102 passed, 0 failed); live `live_media_production.py` 43/43 [`HistoryTest/runs/2026-11-28_163222Z_w5-live_media_production_c2aec3d`](../../HistoryTest/runs/2026-11-28_163222Z_w5-live_media_production_c2aec3d/RUN.md); consent 73/73 and speech 32/32 on the same build.
- Image generation (PR 3): unit tests `image_diffusion_candle` (7 plus 1 live-only), `image_produce` (2), gate and classifier tests; workspace run [`HistoryTest/runs/2026-11-28_160638Z_media-production_28cad9f`](../../HistoryTest/runs/2026-11-28_160638Z_media-production_28cad9f/RUN.md) (1057 passed, 0 failed). Live with the real SD-Turbo and ViT models (43/43 checks: real 256 and 512 pixel images, marks, seeds, both routes, prompt and output gates, switch off, fail closed, consent quarantine, hostile parameters): [`HistoryTest/runs/2026-11-28_161645Z_w5-live_media_image_28cad9f`](../../HistoryTest/runs/2026-11-28_161645Z_w5-live_media_image_28cad9f/RUN.md), `tests/real/production/live_media_image.py`. Speech re-run on the same build: [`HistoryTest/runs/2026-11-28_161958Z_w5-live_media_speech_28cad9f`](../../HistoryTest/runs/2026-11-28_161958Z_w5-live_media_speech_28cad9f/RUN.md) (32/32); an earlier invocation without the Piper path printed `skipped` and is marked invalid.

- Unit tests: `media_content_gate` (10), `media_provenance` (6), `media_output_registry` (5), `media_produce` route tests (4), `speech_asr_candle` (4), `speech_transcribe` (2), `speech_tts_worker` (5), `media_safety_models` (2). Run folder: [`HistoryTest/runs/2026-11-28_154525Z_media-production_c315915`](../../HistoryTest/runs/2026-11-28_154525Z_media-production_c315915/RUN.md) (workspace: 1038 passed, 0 failed, 14 skipped).
- Live speech (32/32 pass, real Piper, Whisper and DistilBERT): [`HistoryTest/runs/2026-11-28_154744Z_w5-live_media_speech_c315915`](../../HistoryTest/runs/2026-11-28_154744Z_w5-live_media_speech_c315915/RUN.md), `tests/real/production/live_media_speech.py`.
- Live text, gate and quarantine (29/29 pass, earlier run on the PR 1 commit): [`HistoryTest/runs/2026-11-28_153011Z_w5-media-production_7787623`](../../HistoryTest/runs/2026-11-28_153011Z_w5-media-production_7787623/RUN.md), `tests/real/production/live_media_production.py` with the real `stories260K` model ([`commands/real-run-production-tests.md`](../commands/real-run-production-tests.md)).
