# 2026-12-12_192628Z_runtime-gemma3n-audio_1a6f9e2 — PRC-21b Gemma 3n E2B audio tower native vs float64 Hugging Face + JFK transcription

- **Date (UTC) / duration:** 2026-12-12T19:26:28Z / 764.1 s
- **Requested by / task or thread:** PRC-21b Gemma 3n audio thread
- **Commit / branch / PR:** 1a6f9e293b4d059412c88dcc9cc8810a1d9baa2d (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-gemma3n-audio (integration test)
- **Machine:** cloud container

## What was tested and why

Native Gemma 3n audio (USM log-mel, sub-sampling convs, 12 Conformer blocks, embed_audio) with bf16 weights read from the Hugging Face checkpoint beside the GGUF: prompt ids vs Gemma3nProcessor, log-mel vs Gemma3nAudioFeatureExtractor._extract_spectrogram in float64, the 189 soft vectors vs Hugging Face Gemma3nAudioEncoder + Gemma3nMultimodalEmbedder in float64 on the same weights, text-model logits over the whole 207-position audio prompt vs gemma3n_ref.py fed the reference soft vectors, greedy transcription.

## How it was run

ggml-org/gemma-3n-E2B-it-GGUF Q8_0 hard-linked into a folder with unsloth/gemma-3n-E2B-it safetensors (fetch ids gemma-3n-e2b-it-gguf, gemma-3n-e2b-it-hf; Gemma terms accepted for testing 2026-11-29), loaded directly. Clip whisper.cpp samples/jfk.wav (11 s, US public-domain speech, sha256 59dfb9a4...). References: artifacts/gemma3n_audio_ref.py (transformers 5.27.1, torch 2.15 CPU, float64) and artifacts/gemma3n_ref.py --embeds; reference file digests in artifacts/reference-sha256.txt. Bars stated before the run: log-mel < 1e-3 abs; soft vectors < 1e-2 of the range and cosine > 0.9999 (Voxtral / Qwen2-Audio bar); logits same argmax and < 2e-2 abs (text bar).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 764.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1a6f9e293b4d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/aart/dump.json`: other evidence
- `artifacts/aart/gemma3n_audio_ref.py`: other evidence
- `artifacts/aart/gemma3n_ref.py`: other evidence
- `artifacts/aart/mel_check.py`: other evidence
- `artifacts/aart/meta.json`: other evidence
- `artifacts/aart/prompt_ids_gguf.json`: other evidence
- `artifacts/aart/reference-sha256.txt`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_192628Z_runtime-gemma3n-audio_1a6f9e2`
