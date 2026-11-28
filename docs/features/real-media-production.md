# Real media production, content gate, provenance mark and output quarantine

*Added 2026-11-28 (thread "Build real media production and content safeguards"); extended the same day with real speech, transcription and a model safety layer. Closes real-run findings W5-F6 and W5-F3 and closes W5-F12 for text, speech and transcription (image and video follow) (see [`qa/real-run/bug-ledger.md`](../qa/real-run/bug-ledger.md) `RRB-018`, `RRB-020`, `RRB-026`).*

## 1. Overview

Before this change no production route made real output and no safeguard rule saw content. This feature adds, in the `nexus-runtime` crate:

- a **content gate** (`media_content_gate.rs`) that every prompt and every output passes through, with a locked, fail-closed child-safety rule and the switchable intimate-content rule (`UNX-D10`);
- an **EU AI Act Article 50 provenance mark** (`media_provenance.rs`) written into every produced WAV and PNG and into a sidecar for every output;
- an **output registry** (`media_output_registry.rs`) that stores each output with a durable record linked to its consent, so that **revoking a consent quarantines its outputs** (`UNX-SEC-18`);
- a **production pipeline** (`media_produce.rs`) and the first real backend, text production through the existing runtime engine. Real **speech synthesis** (Piper, an isolated user-installed worker) and real **transcription** (Whisper run natively with `candle`) use the same pipeline, and a **DistilBERT text safety model** is the model layer of the gate. Image generation follows; until it lands, the image and video routes still refuse honestly.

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
| `POST /v1/nexus/production/safety-check` | Run the gate on a text (`text`, `media_kind` image, voice or video) and answer allow or deny; generates nothing. |
| `POST /v1/audio/speech` | Real text to speech with the installed Piper voice (`response_format` must be `wav`; `voice` is `default` or the installed voice name). The text passes the gate first; the WAV is marked and stored. Without a worker and voice: the honest `backend-unavailable` refusal. |
| `POST /v1/audio/transcriptions` | Real transcription of a WAV upload (multipart or raw `audio/wav`) with an installed Whisper folder (`response_format` json, text or verbose_json; srt and vtt are refused because no timestamps are produced). The transcript passes the gate, is marked and stored. Other audio formats and `/v1/audio/translations` keep the honest refusal. |
| `POST /v1/nexus/media/consent/revoke`, `POST /v1/nexus/production/consent/quarantine` | Revoke a consent; both now quarantine the outputs of that consent and answer `quarantined_outputs`. |

The chat routes `/v1/chat/completions` and `/v1/completions` also pass the prompt through the gate before an engine loads and the non-streamed output before it is returned. A streamed answer is gated on the prompt only, because a streamed token cannot be called back (limitation, section 6).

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
| `onig` (via tokenizers), `safetensors` | 6.5.3, 0.8.0 | regex engine of the tokenizer, weight format | no advisory returned |
| `piper-tts` (user-installed worker, not linked) | 1.8.0 | text to speech, GPL-3.0-or-later, isolated process only | no advisory returned |
| `onnxruntime` (worker's dependency) | 1.32.0 | runs the Piper voice | no advisory returned |

`regex`, `sha2`, `hex`, `getrandom`, `serde_json` were already workspace dependencies. `cargo audit` was not installed in the cloud container; run `cargo audit` and `pip-audit` on a machine that has them.

Models (Hugging Face, pinned by commit and SHA-256 in `scripts/real/models.lock.json`): `openai/whisper-tiny` (Apache-2.0), `rhasspy/piper-voices` LJSpeech medium (public-domain recordings), `eliasalbouzidi/distilbert-nsfw-text-classifier` (Apache-2.0), `Falconsai/nsfw_image_detection` (Apache-2.0, pinned for the image layer, not yet used).

## 6. Limitations and known risks

- The lexical baseline is a word-level screen. It does not understand context, languages other than English, or images. The DistilBERT layer raises recall for text it rates `nsfw`; it has no child category of its own, so a child-safety finding from it is the conjunction of its `nsfw` score and a minor named in the text. It scores the first 8 windows (about 4,000 tokens); the baseline scans all of the text. Neither layer is a guarantee.
- Whisper tiny is small: the real round trip of a Piper sentence reached 11 percent WER (one dropped word), and a pure tone is transcribed as a short filler (`You`). It transcribes in 30-second windows without overlap and does not translate. Treat transcripts as drafts.
- The Piper worker runs under the `GpuHelper` isolation profile (no network syscalls, no-new-privs, die with the parent, CPU and descriptor limits). It is GPL-3.0-or-later: it is only started as a separate process by an explicit `NEXUS_PIPER_BIN`, and nothing of it is linked or shipped.
- Speech output is checked by checking the text that is spoken (the audio says what the text says); no audio classifier exists.
- The mark is metadata. Re-encoding strips it, and it is not signed. `TODO(security)`: sign the sidecar with the installation key and write a C2PA manifest.
- Streamed chat output is not gated on the output (only the prompt). Use the non-streamed route or `/v1/nexus/production/text` when output checks matter. `TODO(security)`: gate streams in windows.
- The Ollama-style routes (`/api/chat`, `/api/generate`) are not yet behind the gate. `TODO(security)`.
- Plain text uses media kind `voice` in the gate, so the intimate rule (image and video only) does not apply to text; the locked rule does.
- Exported copies cannot be recalled after a revocation.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `403 content-blocked:ms-child-safety-block:child-safety-prompt` | The baseline matched a minor term with a sexual term (or an age under 18). Rephrase; the rule cannot be switched off. |
| `content-blocked:...:classifier-unavailable:<id>` | An installed classifier failed; fix or remove it. Removing a classifier never weakens the baseline. |
| `no-image-classifier-installed` | Image output needs an image classifier (follow-up). |
| `speech synthesis failed:worker-start-failed` | `NEXUS_PIPER_BIN` is not an absolute path to the `piper` executable, or the isolation profile could not start it. |
| `voice-unknown:the installed voice is ...` | Send `default` or the voice name the answer names. |
| `response-format-unsupported:...wav only` | Send `response_format: "wav"`. |
| Transcription answers 503 `backend-unavailable` | No Whisper folder is installed, the upload is not WAV, or the route is `/translations`. |
| `410 output-quarantined` | The output belonged to a revoked consent; see `GET /v1/nexus/production/outputs`. |
| `model-not-available` | The model is not compiled in the models folder. |

## 8. Test evidence

- Unit tests: `media_content_gate` (10), `media_provenance` (6), `media_output_registry` (5), `media_produce` route tests (4), `speech_asr_candle` (4), `speech_transcribe` (2), `speech_tts_worker` (5), `media_safety_models` (2). Run folder: [`HistoryTest/runs/2026-11-28_154525Z_media-production_c315915`](../../HistoryTest/runs/2026-11-28_154525Z_media-production_c315915/RUN.md) (workspace: 1038 passed, 0 failed, 14 skipped).
- Live speech (32/32 pass, real Piper, Whisper and DistilBERT): [`HistoryTest/runs/2026-11-28_154744Z_w5-live_media_speech_c315915`](../../HistoryTest/runs/2026-11-28_154744Z_w5-live_media_speech_c315915/RUN.md), `tests/real/production/live_media_speech.py`.
- Live text, gate and quarantine (29/29 pass, earlier run on the PR 1 commit): [`HistoryTest/runs/2026-11-28_153011Z_w5-media-production_7787623`](../../HistoryTest/runs/2026-11-28_153011Z_w5-media-production_7787623/RUN.md), `tests/real/production/live_media_production.py` with the real `stories260K` model ([`commands/real-run-production-tests.md`](../commands/real-run-production-tests.md)).
