# Native audio input: Voxtral listens inside NEXUS (NRT-8)

## 1. Overview

A Voxtral model loaded with its audio projector **listens to speech natively in NEXUS**: the Whisper-style log-mel
front end, the audio encoder and Voxtral's projector run in-process (Rust, CPU, candle), and the resulting soft tokens
go straight into the native text engine. No Ollama, llama.cpp, Whisper binary or Python is involved. The model can
transcribe a clip, answer questions about it, or follow spoken instructions.

This is stage `NRT-8` of [the native runtime plan](../roadmap/NATIVE-RUNTIME-PLAN.md). Before it, speech reached a
model only as text, through the separate Whisper transcription route.

## 2. How it works

```mermaid
flowchart LR
  A[WAV from client<br/>input_audio part or --audio] --> B[bounded WAV decoder<br/>mono, 16 kHz]
  B --> C["log-mel: 30 s windows,<br/>Hann STFT 400/160, 128 Slaney bins,<br/>log10, max-8 floor, (x+4)/4"]
  C --> D[2 x conv1d + GELU<br/>1500 frames per window]
  D --> E[32 pre-LN blocks<br/>1280 wide, 20 heads]
  E --> F[stack 4 frames<br/>Linear, GELU, Linear<br/>375 tokens per window]
  F --> G[text engine<br/>BEGIN_AUDIO + 375 x AUDIO,<br/>causal]
  G --> H[answer]
```

- **Loading** (`crates/nexus-ollama/src/compiler.rs`, `direct.rs`): a llama.cpp `clip` GGUF with
  `clip.has_audio_encoder` is read by `audio_spec_from_mmproj`. The projector type must be on the allow-list
  `SUPPORTED_AUDIO_PROJECTORS` (`voxtral`), and every tensor name and shape is checked against
  `expected_audio_tensors`. The geometry lands in the manifest as `architecture.variant.audio`. Quantised projector
  tensors (Voxtral's Q8_0) are widened to F16. A GGUF loads directly with the `mmproj-*.gguf` next to it.
- **Encoder** (`crates/nexus-runtime/src/audio_voxtral.rs`): built on the first clip (about 2.7 GB of f32 weights for
  Voxtral Mini), kept for the life of the engine. Each started 30 s window becomes 375 soft tokens; the clip is padded
  with silence to whole windows, and the log-mel floor is taken over the whole padded clip, as the Hugging Face
  feature extractor does.
- **Text side** (`crates/nexus-runtime/src/tokenizer.rs`, `engine.rs`): Voxtral GGUFs carry an unrelated chat
  template, so the converter names the `voxtral` renderer. It writes `<s>`, an optional
  `[SYSTEM_PROMPT]...[/SYSTEM_PROMPT]`, and for each user turn `[INST]`, then `[BEGIN_AUDIO]` and 375 `[AUDIO]`
  placeholders per window, then the text, then `[/INST]`. The `tekken` pre-tokenizer (case runs, single digits) is
  native too. Audio spans reuse the picture span machinery (`ImageSpan`, fed causally).
- **APIs** (`server.rs`, `embed_rerank.rs`, `vision_input.rs`, `main.rs`): OpenAI `/v1/chat/completions` content
  parts `{"type": "input_audio", "input_audio": {"data": "<base64 WAV>", "format": "wav"}}`; the response carries
  `nexus_vision: {"status": "grounded", "audio_parts": n, "encoder": "native voxtral whisper"}`. CLI:
  `nexus-runtime run MODEL --audio clip.wav --prompt "..."`. Rust: `NexusEngine::generate_chat_audio`,
  `generate_chat_media`, `encode_audio`, `audio_token_count`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Huge or endless audio | base64 capped at 32 MiB per part, at most 4 parts per request; WAV decoder caps length; at most 120 s per clip (4 windows) before any encoder work | CWE-400, CWE-409, NIST SC-5 |
| Malformed WAV | in-tree decoder with checked offsets; only PCM 8/16/24/32-bit and float 32-bit, 1 or 2 channels, 8 to 192 kHz; non-finite samples refused | CWE-20, CWE-125 |
| Unsupported formats | only `wav` parts are accepted; others are refused by name | CWE-20 |
| Forged audio boundaries in text | `[BEGIN_AUDIO]`, `[AUDIO]`, `[INST]` are control ids inserted by code; message text is never parsed for control tokens | CWE-74, OWASP LLM01 |
| Malformed model file | projector allow-list; every tensor shape checked; geometry bounds (64 to 256 mel bins, 1500-frame window, stack factor divides it, output width equals the text width); non-finite encoder output refused | CWE-20, CWE-754, NIST SI-10 |
| Silent wrong answer | a model without an audio encoder refuses audio parts instead of answering from the text alone | CWE-754 |
| Cross-request leakage | prompts with audio bypass the prefix cache (placeholder ids are the same for every clip) | CWE-200 |
| Mid-generation injection on audio prompts | `nexus_inject` is refused with audio input (not supported yet) | CWE-20 |
| Information in errors | refusals are fixed strings; no path or client data is echoed | CWE-209, ASVS V7.4 |

No `unsafe` code; weights are plain numbers read from the model file. `TODO(security)`: audio sent for understanding
does not pass a safety classifier (there is none for input audio); the text answer still passes the content gate.

## 4. How to use it

```bash
# 1. Fetch the pinned test model (Apache-2.0, about 3.1 GB) - or use your own Voxtral GGUF + mmproj.
python3 -I scripts/real/fetch_models.py fetch voxtral-mini-3b-gguf

# 2. One-off question about a clip (16 kHz mono WAV is best; other rates are resampled).
nexus-runtime run ~/models/voxtral-mini-3b-gguf/Voxtral-Mini-3B-2507-Q4_K_M.gguf \
  --audio speech.wav --prompt "Transcribe this audio exactly." --temperature 0

# 3. Server: OpenAI shape (put the GGUF and its mmproj in the models folder).
curl -s localhost:11434/v1/chat/completions -H 'Content-Type: application/json' -d '{
  "model": "Voxtral-Mini-3B-2507-Q4_K_M", "temperature": 0, "messages": [{"role": "user", "content": [
    {"type": "input_audio", "input_audio": {"data": "'"$(base64 -w0 speech.wav)"'", "format": "wav"}},
    {"type": "text", "text": "What is the speaker asking for?"}]}]}'
```

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| candle-core, candle-nn | 0.11.1 (already pinned) | CPU matmul, conv1d, LayerNorm, softmax | no new crate added; see earlier security log entries |

No new crates. The NumPy reference used for testing (`voxtral_ref.py`, archived with the run) needs numpy and scipy
(for `erf` only); it is a test tool, not shipped.

## 6. Limitations and known risks

- Projector `voxtral` only. Qwen2-Audio, Ultravox and Gemma 3n audio are not supported yet.
- WAV only (no MP3, Ogg, FLAC decoders until a pinned decoder passes a CVE check).
- At most 120 s per clip and 4 clips per request; a request carries pictures or audio, not both.
- CPU speed (4 vCPU cloud, Voxtral Mini 3B Q4_K_M): 60 to 70 s for a one-sentence answer or transcription of an
  11 s clip (one 30 s window: encoder, 375-token prefill and about 15 to 30 answer tokens).
- `nexus_inject` and the Ollama `/api/chat` route do not take audio yet.
- Every clip is padded to whole 30 s windows (375 tokens each), so short clips cost as much as 30 s ones.

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| `this model has no audio encoder; it cannot listen to audio` | The model was loaded without its `mmproj-*.gguf`. Put the mmproj next to the GGUF (exactly one). |
| `note: the projector (vision or audio) is not used (...)` at load | The projector type or a tensor shape is not supported; the model runs text-only. |
| `audio parts must be wav` | Convert the clip to WAV (for example `ffmpeg -i in.mp3 -ar 16000 -ac 1 out.wav`). |
| `audio clips must be between 0 and 120 seconds` | Split long recordings into clips of at most 120 s. |
| `a request may carry pictures or audio, not both` | Send pictures and audio in separate requests. |

## 8. Test evidence

- [`2026-12-02_020722Z_runtime-audio_b02f455`](../../HistoryTest/runs/2026-12-02_020722Z_runtime-audio_b02f455/RUN.md):
  `tests/audio_voxtral_real.rs`, 2 passed. Log-mel features equal the float64 NumPy reference (max |diff| below
  1e-6); the 375 soft tokens match with max |diff| 0.0012 on values up to 2.8, worst cosine 0.999997. Greedy answers on
  the JFK clip: "And so my fellow Americans, ask not what your country can do for you, ask what you can do for your
  country." (word for word) and "The speaker asks people not to ask what their country can do for them."
- [`2026-12-02_021136Z_runtime-audio_b02f455`](../../HistoryTest/runs/2026-12-02_021136Z_runtime-audio_b02f455/RUN.md):
  `tests/real/runtime/test_audio_real.py` through `nexus-runtime serve`, 4 of 4: transcription, question, a no-audio
  control (the model does not produce the sentence), and hostile parts refused.
- Unit tests: `audio_voxtral::tests` (log-mel shape and tone peak, hostile input), `vision_input::tests::
  hostile_audio_is_refused`, `tokenizer::tests::tekken_pretokenizer_splits_case_runs_and_digits`.
- Regression: [`2026-12-02_021504Z_runtime_b02f455`](../../HistoryTest/runs/2026-12-02_021504Z_runtime_b02f455/RUN.md) (regression, 1253 passed, 0 failed).
