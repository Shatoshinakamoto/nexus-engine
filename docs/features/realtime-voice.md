# Realtime voice channel (UNX-RUN-11)

## 1. Overview

`GET /v1/nexus/realtime/ws` is a WebSocket that carries speech both ways with native models only. The caller
streams microphone audio; the server finds where each turn ends, writes the turn down with Whisper, answers with a
chat model and speaks the answer with the native voice (VITS, else Parler-TTS) while the model is still writing. A
caller who speaks over the answer cancels it (barge-in). Every delay is measured on the wall clock and reported.

Before 2026-12-08 only the event contract and a pure state machine existed (`realtime.rs`) and the channel refused.
`POST /v1/nexus/realtime/channel` now answers with the WebSocket path when the speech models are installed, and
still gives the honest refusal when they are not.

## 2. How it works

```mermaid
sequenceDiagram
  participant C as Client
  participant R as Reader (realtime_ws.rs)
  participant T as Response task
  participant W as Writer
  C->>R: input_audio_buffer.append (PCM16 16 kHz, base64)
  R->>R: StreamingVad (speech_vad.rs)
  R->>W: speech_started / speech_stopped / committed
  R->>T: turn audio
  T->>T: Whisper (speech_asr_candle) -> transcript
  T->>T: chat model generate_chat, cut into sentences
  T->>T: each sentence: content gate -> VITS streaming
  T->>W: transcript, text deltas, audio deltas, response.done
  C->>R: new speech while answering
  R->>W: active response = none (queued audio dropped), response.done cancelled + flush_ms
  R->>T: cancel flag (engines stop at their next step)
```

- **Turns.** With server VAD (default: threshold 0.5, 300 ms prefix padding, 500 ms silence, 120 ms minimum speech)
  the turn is the audio from speech start minus the padding to the end of the silence. With `turn_detection: null`
  the client sends `input_audio_buffer.commit`. A turn longer than 30 s is committed at 30 s.
- **Pipelining.** The chat model runs on one blocking worker and hands each finished sentence to the voice; the first
  sentence is spoken while the rest is written.
- **Barge-in / flush.** The writer task owns the socket. Every audio delta carries its response id; when the response
  is cancelled the active id is cleared first, so queued audio deltas are dropped. The flush time is measured from
  the moment the new speech was detected to the moment the cancel notice is written (no audio of that response can
  follow it). The engines then stop at their next step; that time is reported separately as `engine_stop_ms`.
- **Delays.** `response.done` carries `nexus_delays`: `asr_ms`, `first_text_ms`, `tts_ms`, `first_audio_latency_ms`
  (turn end to first audio written), `turn_to_done_ms`, and `roundtrip_ms` (barge-in speech start to the first audio
  of the next answer). `nexus.delays.get` returns the session record of `realtime::DelayRecord`.
- **Storage.** A completed answer's audio is stored with the provenance mark (`finish_output`); its id is in
  `response.done.response.nexus_output`.

### Events

Client: `session.update`, `input_audio_buffer.append` / `commit` / `clear`, `response.create`, `response.cancel`,
`nexus.delays.get`.
Server: `session.created`, `session.updated`, `input_audio_buffer.speech_started` / `speech_stopped` / `committed` /
`cleared`, `conversation.item.input_audio_transcription.completed`, `response.created`,
`response.audio_transcript.delta` / `done`, `response.audio.delta` (base64 PCM16 with `sample_rate`),
`response.audio.done`, `response.done` (`completed`, `cancelled`, `incomplete`, `failed`), `nexus.response.stopped`,
`nexus.delays`, `error`.

### `session.update` settings

| Key | Type | Default | Allowed | Notes |
|---|---|---|---|---|
| `instructions` | string | short voice-assistant prompt | <= 2000 chars | system message |
| `turn_detection` | object or `null` | server_vad | `type: server_vad`, `threshold` 0.05..0.95, `prefix_padding_ms` 0..2000, `silence_duration_ms` 50..5000, `min_speech_ms` 0..5000, `create_response`, `interrupt_response` | `null` = client commits |
| `max_response_output_tokens` | integer | 96 | 1..512 | answer length cap |
| `input_audio_transcription.language` | string | auto | lowercase code or `auto` | Whisper language |
| `input_audio_format` / `output_audio_format` | string | `pcm16` | `pcm16` | input is mono 16 kHz |

Unknown keys are refused (`session-invalid`).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Anyone on the machine or a web page drives the models | Management route: bearer token, cross-origin refused (middleware); refused before the upgrade | CWE-306, CWE-346, NIST AC-3 |
| Resource exhaustion | 8 channels; 128 KiB messages; 64 KiB audio chunks; 30 s turns; 12 history messages; 512 tokens; 5 min idle close; bounded queues | CWE-400, NIST SC-5 |
| Malformed input | typed parsing, unknown events and keys refused, base64 and PCM alignment checked, VAD ranges checked | CWE-20, NIST SI-10 |
| Path traversal in model names | Whisper name allow-listed and joined below the models folder; chat model name through the runtime's validation | CWE-22 |
| Harmful content | transcript gated before it is answered; each sentence gated before its text is sent and again before it is spoken | W5-F6, OGEC-SR-1 |
| Undisclosed synthetic audio | stored answers carry the provenance mark | EU AI Act Art. 50 |
| Information leaks | fixed error strings, no paths; no audio or text logged | CWE-209, CWE-532 |

Browsers cannot set an `Authorization` header on a WebSocket; the channel is meant for the desktop app and local
clients that can. This is a deliberate limit, not a bypass.

## 4. How to use it

1. Install the models: `python3 scripts/real/fetch_models.py whisper-tiny vits-ljs` (plus the safety classifiers
   under `<models>/safety/`) and a chat model.
2. `POST /v1/nexus/realtime/channel` (token) returns the path and the audio format.
3. Connect: `GET /v1/nexus/realtime/ws?model=qwen-0.5b` with `Authorization: Bearer <token>`.
4. Send `{"type":"input_audio_buffer.append","audio":"<base64 PCM16 mono 16 kHz>"}` every 20-100 ms.
5. Play `response.audio.delta` chunks at their `sample_rate`; stop playback when `response.done` says `cancelled`.

The test client in `tests/real/production/live_realtime_voice.py` is a complete standard-library example.

## 5. Dependencies

No new crates. axum 0.7 `ws` feature (workspace), base64 =0.22.1, futures-util 0.3 (already used). Models: Whisper
(candle), VITS / Parler-TTS (candle), any native chat model. Checked 2026-12-08: no new dependency added, so no new
OSV lookup was needed.

## 6. Limitations and known risks

- Measured on the 4-vCPU cloud box: Whisper-tiny takes 1.3-1.6 s for a 3-4 s turn, and the first audio comes about
  2.5 s after the turn ends with Qwen2.5 0.5B. A faster machine (PC pass) or a smaller ASR window would cut this.
- The flush is immediate (0-1 ms), but the engines take up to about 0.85 s to notice the cancel (they check between
  steps); that CPU time is wasted, not heard.
- The VAD is energy based; loud background noise can start turns. Echo of the answer into the caller's microphone
  will barge in unless the client cancels echo.
- One response at a time per channel; a new turn replaces an uninterrupted one.
- Input audio must be 16 kHz mono PCM16; other formats are refused.

- NNS-8 wiring (opt-in): with `NEXUS_REALTIME_THALAMUS=1` each socket also gets a `ThalamusMux` session (see
  [neuro-synaptic-thalamus](neuro-synaptic-thalamus.md)); with it off the channel behaves exactly as before.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| 503 with the UNX-D6 refusal | Whisper or the voice is not installed | fetch `whisper-tiny` and `vits-ljs` |
| 401 | no management token | send `Authorization: Bearer <token>` |
| 429 `realtime-channels-busy` | 8 channels open | close one |
| `audio-invalid` | not base64, or odd byte count | send whole PCM16 samples |
| no `speech_started` | audio too quiet or not 16 kHz | check the sample rate and level |

## 8. Test evidence

- `HistoryTest/runs/2026-12-08_061758Z_unx-run11-realtime-live_c1fa30b` - live, 18/18.
- `HistoryTest/runs/2026-12-08_062400Z_unx-run11-realtime-unit_c1fa30b` - unit + HTTP, 22/22.
