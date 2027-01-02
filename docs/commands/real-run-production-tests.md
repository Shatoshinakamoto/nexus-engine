# `tests/real/production/*.py` - real-run checks for production, media, consent and Fourth Mode safeguards

**Purpose.** Test tooling for workstream W5 of `docs/qa/real-run-test-plan.md` (PR #247). Each script starts the release `nexus-runtime serve` binary on a loopback port with a private temporary models folder and drives it over HTTP, as the desktop apps do. It prints one JSON line per check (`RR-W5-nnn`, with `pass` true or false) and one `FINDING` line per defect the product still has. It is a development record, not a product feature: no crate, package or desktop app reads these files, and they are not shipped.

**Synopsis.**

```
python3 -I tests/real/production/<script>.py <nexus-runtime-binary> [--strict]
python3 -I tests/real/production/cap_trace.py <nexus-runtime-binary|""> <cargo-test-log> <output.csv>
```

**Privileges.** An ordinary user. The scripts bind `127.0.0.1` on ports 18751 to 18758 (one per script), write only below a temporary folder they create and remove, and never open an outside connection. `live_real_models.py` also runs `nexus-ollama compile` (next to the runtime binary) on a copy of a real GGUF file.

## Scripts

| Script | What it does | Ports |
|---|---|---|
| `live_production.py` | Management token guard on every production, media and safeguard route; the generic production job (every refusal, caps, resume checkpoints, accepted job, cancel); the text-adapter, media-adapter and merge routes; the voice fine-tune consent gate (deny, allow, revoked, wrong scope, rule switched off); the image, video, audio, speech and realtime routes. | 18751 |
| `live_media_consent.py` | The nine media safeguard rules (`UNX-D10`): every switchable rule off and on with its warning, the locked child-safety rule and the three presets, consent records (valid and malformed), the job gate, revocation, the production consent check, the record cap. | 18752 |
| `live_fourth_mode_safeguards.py` | The four Fourth Mode profiles, all 12 configurable safeguards off and on, all 13 safeguards evaluated under every profile against an independent oracle, the locked core through every route, the scope allow-list with hostile targets, the `nxguard_` receipts recomputed, restart persistence and a tampered state file. | 18753, 18754 |
| `live_real_models.py` | Text generation with a real tiny model bound to a generation record, a real WAV file to the transcription route, WER and CER on hand-computed pairs, the tool-review gate, metadata hygiene, the modification record and the evaluation gate. | 18755 |
| `live_media_production.py` | Real text production with the compiled `stories260K` model: the stored output, record, sidecar mark and digest; hostile requests; the content gate on the production and chat routes (detection-term stand-ins only, never prohibited content); every switchable rule off with the locked rule still blocking; the provenance switch; consent link, revocation, quarantine (410, folder moved) and refusal of a revoked consent. | 18757 |
| `live_media_image.py` | Real image generation: SD-Turbo text-to-image on both image routes, the PNG and its mark, seeds, the prompt and output gates with the ViT classifier, switch off, fail closed without or with a broken classifier, image-to-image (own output, outside picture with consent, hostile pictures), consent quarantine, hostile parameters. Needs `sd-turbo`, `vit-nsfw-image`, `distilbert-nsfw-text` (several minutes on CPU); skips otherwise. Optional `NEXUS_IMAGE_OUT` keeps the PNGs. | 18759 |
| `live_media_sana.py` | Native Sana-Sprint (`NEXUS_SANA=1`, LTX-E31) through both picture routes: a 1,024-pixel and two 512-pixel pictures, the PNG and its mark, repeatable seeds, ten refusals of what the model does not do, the prompt gate, the switch off or misspelt, and fail closed without a classifier. Needs `sana-sprint-0.6b` (Gemma terms, `--accept-licence sana-sprint-0.6b`) and `vit-nsfw-image`, 9 GiB of free memory; about 2 minutes on 4 CPU cores; skips otherwise. Optional `NEXUS_IMAGE_OUT` keeps the PNGs. Added 2026-12-26. | 18797 |
| `live_media_audio.py` | Real text-to-music: MusicGen small on `/v1/nexus/audio/generate`, a real 32 kHz WAV, spectral sanity, seed and prompt change the sound, signed mark, prompt gate, consent quarantine, hostile parameters, honest refusal without the model. Needs `musicgen-small` (CC-BY-NC, `--accept-licence musicgen-small`) and `distilbert-nsfw-text`; about 2 minutes on CPU; skips otherwise. Optional `NEXUS_AUDIO_OUT` keeps the WAVs. | 18761 |
| `live_ogec_audio_stream.py` | OGEC-3 streamed text-to-music on `/v1/nexus/audio/generate/stream`: NDJSON chunk contract with clip-clock timestamps, first chunk before the end, joined PCM vs the whole-clip route (SNR), signed stored output, gate and parameter refusals before any audio, disconnect frees the engine and stores nothing. Needs `musicgen-small` and `distilbert-nsfw-text`; about 2 minutes on CPU; skips otherwise. | 18763 |
| `live_ogec_speech_stream.py` | OGEC-6 native speech (Parler-TTS tiny, no Piper worker): `/v1/nexus/speech/generate/stream` NDJSON contract at 44.1 kHz, first chunk before the end, signed stored output, gate refusals on the text and the voice description, parameter refusals, `/v1/audio/speech` served in process (marked WAV, named 400s for speed / voice / format), disconnect frees the engine and stores nothing. Needs `parler-tts-tiny` and `distilbert-nsfw-text`; about 3 minutes on CPU; skips otherwise. | 18764 |
| `live_ogec_lazy.py` | OGEC-7 generator release: an idle server holds no generator; first vs second request time for speech, music and SD-Turbo; release after `NEXUS_GEN_IDLE_SECS=20` with resident memory back near idle and `/health` fast throughout; memory-pressure-only release waits 30 s idle; invalid value falls back to 600; status route needs the token. Needs `parler-tts-tiny`, `musicgen-small`, `sd-turbo`, `distilbert-nsfw-text`, `vit-nsfw-image`; about 9 minutes on CPU; skips otherwise. | 18766-18768 |
| `live_media_speech.py` | Real speech: Piper text to speech, the provenance mark in the WAV, native Whisper transcription of that WAV, WER from the product's own score route, the DistilBERT safety layer (allow, deny, off, locked rule), hostile audio and text. Needs `NEXUS_PIPER_BIN` and the three models; skips otherwise. | 18758 |
| `live_image_jobs.py` | `UNX-RUN-08` / `UNX-API-08` / `UNX-QA-05`: an SD 2.1 text-to-image job renders, completes with an `output_id` and stays cancellable; an image preview job renders 256 x 256; edit jobs and previews of other kinds are refused with named reasons; a fixed-seed 512 x 512 DDIM picture rendered twice is pixel-identical and is kept for the reference comparison. Needs `sd21-base`, `vit-nsfw-image`, `distilbert-nsfw-text` (safety models under `<models>/safety/`); about 20 minutes on 4 CPU cores. Added 2026-12-07. | 18793 |
| `live_speech_measure.py` | `UNX-QA-04`: Whisper-tiny transcription of LibriSpeech test-clean (FLAC converted with `ffmpeg`) scored by the runtime's own WER/CER route, native VITS speech of LJSpeech-1.1 lines with real-time factor, time to first audio and round-trip WER, five reports posted to `/v1/nexus/speech/reports`. Options `--bin`, `--librispeech`, `--ljspeech-rows`, `--stt-limit` (0 = all), `--tts-limit`, `--out`, `--port`. Added 2026-12-07. | 18791 |
| `cap_trace.py` | Risk-sampled trace of the 16,860 capability entries to code and tests, plus the shared receipt check measured separately. | 18756 |
| `_harness.py` | Shared helpers (server start and stop, HTTP calls, check and finding output). Not run by itself. | - |

## Arguments, options and environment

| Name | Type, default | What it does |
|---|---|---|
| `argv[1]` | path, required | The `nexus-runtime` binary (`target/release/nexus-runtime`). For `cap_trace.py` it may be an empty string to skip the live receipt comparison. |
| `argv[2]` (`cap_trace.py`) | path | A `cargo test` log of a full workspace run. Rust tests that passed in it are the "executed" tier. Without it the tier is empty. |
| `argv[3]` (`cap_trace.py`) | path, default `cap-trace.csv` | Output table, one row per sampled capability. |
| `--strict` | flag | Exit 1 when a finding is open, not only when a check fails. Without it a finding is printed but the exit code stays 0, so a known defect does not hide the other results. |
| `NEXUS_PIPER_BIN` | absolute path | A user-installed `piper` (`pip install piper-tts==1.8.0` in a venv). Used by `live_media_speech.py` and passed to the server it starts; without it the script skips. | 
| `NEXUS_REAL_MODELS` | folder, default `~/.cache/nexus-real-models` | Where `scripts/real/fetch_models.py` put `tiny-llama-260k` and `whisper-tiny`. A missing model prints `skipped` for its checks; a skip is never a pass. |
| `NEXUS_MANAGEMENT_TOKEN`, `NEXUS_RUNTIME_STATE_PATH` | set by the scripts | Given to the server they start (a throw-away token, a temporary state file). The caller's own values are removed first. |

Exit codes: `0` every check passed (and, with `--strict`, no open finding); `1` a check failed or a strict finding is open. Output: JSON lines on stdout; the last line is `{"summary": ..., "checks": n, "failed": n, "findings": n}`.

## Examples

```bash
# Build once, fetch the two small real models, then run everything and archive it.
cargo build --release -p nexus-runtime -p nexus-ollama
python3 -I scripts/real/fetch_models.py fetch tiny-llama-260k whisper-tiny
for s in live_production live_media_consent live_fourth_mode_safeguards live_real_models live_media_production live_media_speech live_media_image; do
  python3 scripts/history_test.py run --area "w5-$s" --kind e2e --title "W5 $s" -- \
    python3 -I tests/real/production/$s.py target/release/nexus-runtime
done

# Capability trace: first a full workspace test log, then the sample.
cargo test --release --workspace --no-fail-fast > ws.log 2>&1
python3 -I tests/real/production/cap_trace.py target/release/nexus-runtime ws.log cap-trace.csv
```

## Security

- **Threats considered.** A test that fakes success (a skipped or constant result counted as a pass, CWE-345); a test that leaves a listener or a file behind (CWE-377); a test that sends prohibited content (it never does: the child-safety and intimate-content rules are tested through their switches, records and gates only, because no content hook exists, see the results page).
- **Controls.** Loopback bind only (NIST SC-7), throw-away models and state folders removed at the end, no shell (`subprocess` with an argument list, CWE-78), no outside network, no secrets (the management token is a fixed test string), synthetic people and digests. A finding is printed as a finding, never as a pass.
- **Dependencies.** Python standard library only; nothing to check for CVEs.

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `server did not start` | The port is in use or the binary is missing. Build with `cargo build --release -p nexus-runtime`; free the port. |
| `skipped: tiny-llama-260k not fetched` | Run `python3 -I scripts/real/fetch_models.py fetch tiny-llama-260k`. |
| `catalog parse changed` (`cap_trace.py`) | The encyclopedia no longer has 16,860 parseable entries; fix the catalog or the parser before trusting a count. |
