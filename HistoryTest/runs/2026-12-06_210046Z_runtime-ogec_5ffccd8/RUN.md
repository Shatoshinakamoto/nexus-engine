# 2026-12-06_210046Z_runtime-ogec_5ffccd8 — OGEC-6c VITS voice: parity with the reference, speed, streaming, Whisper WER vs eSpeak phonemes and vs Parler

- **Date (UTC) / duration:** 2026-12-06T21:00:46Z / not recorded
- **Requested by / task or thread:** OGEC-6c native fast voice
- **Commit / branch / PR:** 5ffccd84 / not recorded
- **Area / components under test:** runtime-ogec (bench test)
- **Machine:** cloud container

## What was tested and why

The new native VITS voice (ogec_vits.rs, kakao vits-ljs, MIT) and native pronunciation (ogec_g2p.rs, CMUdict). Checks: (1) numbers match the Hugging Face transformers 5.26 reference with all noise 0; (2) speed and time to first audio on 4 vCPU, whole clip and two streaming plans; (3) intelligibility by Whisper tiny WER on 6 fixed benign sentences, with the native dictionary front end and with eSpeak NG IPA (phonemizer 3.3.0, test container only) as the upper bound; (4) Parler-TTS tiny q8 (the current native engine) on the same 6 sentences on the same machine. Acceptance (plan OGEC-6c): RTF below 1 and WER no worse than Parler.

## How it was run

Cloud container, 4 vCPU Xeon 2.3 GHz, release build. ogec_vits_check <vits-ljs> <dump> (reference dump from input/vits_ref.py, 57 token ids). ogec_vits_stream <vits-ljs> <whisper-tiny> <out> 42 24:256:13,40:40:16 -- <6 sentences> (native G2P), then the same with --ipa input/ipa.txt (eSpeak IPA) and plan 24:256:13. OGEC_TTS_PRECISION=q8 ogec_tts_stream <parler-tts-tiny> <whisper-tiny> <out> 42 20:10:3 -- <same 6 sentences>. Models: vits-ljs rev 3bcb8321 model.safetensors sha256 de49924f..., cmudict.dict sha256 81917843... (cmusphinx/cmudict 74790861), whisper-tiny and parler-tts-tiny as pinned in scripts/real/models.lock.json.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Parity: 37376 samples equal length, max abs diff 7.0e-5, SNR 81.1 dB vs reference. Speed (means over 6 sentences): VITS whole clip RTF 0.39; streaming 24->256 frames with 13 frames context RTF 0.50, first audio 354 ms, joined stream bit-identical to the whole clip (SNR reported 999 = zero error); fixed 40-frame chunks with 16 context RTF 0.81, first audio 456 ms. Context needed for identical output measured on one sentence: 8 frames 26.4 dB, 12 frames 102.6 dB, 13 frames identical. Decoder optimisation: candle im2col conv RTF 1.27 -> per-tap candle matmul 0.75 -> direct gemm with accumulation 0.40 (same sentence). Intelligibility: VITS native G2P WER mean 0.028 (one miss: 'Dr.' transcribed as 'Dr.' counted vs 'Doctor'; '7:45' formatting), VITS eSpeak IPA WER mean 0.028, Parler q8 whole-clip WER mean 0.378 and streamed 0.228 (Parler hallucinates on sentences 1, 3, 4). Parler q8 RTF 5.13 whole / 5.75 streamed, first audio 1175 ms streamed. VITS is about 12x faster than Parler with lower WER.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None for VITS. An earlier native G2P run (not archived as a separate run, recorded here) misheard 'Hello there' as 'below their' because 'there' was in the unstressed function-word list; removed from the list, then WER matched eSpeak. RTF is about 1.7x PyTorch's 0.23 on the same machine (oneDNN); acceptable, more decoder tuning is possible later. Whisper tiny is a weak judge; WER on 6 sentences is a small sample.

## Verdict: pass

Both acceptance limits met: RTF 0.39-0.50 < 1, and WER 0.028 <= Parler's 0.378; reference parity 81 dB.

## How to reproduce

python3 -I scripts/real/fetch_models.py fetch vits-ljs whisper-tiny parler-tts-tiny; cargo build --release -p nexus-runtime --example ogec_vits_check --example ogec_vits_stream --example ogec_tts_stream; run the commands in How with the sentences in input/sentences.txt (one per argument). The reference dump needs a throwaway venv with torch + transformers + phonemizer and espeak-ng (test container only): python -I input/vits_ref.py <vits-ljs> <dump> 'Hello, my dog is cute.'

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/wav/s0_native-g2p_whole.wav`: other evidence
- `artifacts/wav/s1_native-g2p_whole.wav`: other evidence
- `artifacts/wav/s2_native-g2p_whole.wav`: other evidence
- `artifacts/wav/s3_native-g2p_whole.wav`: other evidence
- `artifacts/wav/s4_native-g2p_whole.wav`: other evidence
- `artifacts/wav/s5_native-g2p_whole.wav`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/ipa.txt`: test project as it was given to the test
- `projects/input/reference_meta.json`: test project as it was given to the test
- `projects/input/sentences.txt`: test project as it was given to the test
- `projects/input/vits_ref.py`: test project as it was given to the test
- `results/results/parity.json`: result file
- `results/results/parler_q8.jsonl`: result file
- `results/results/vits_espeak.jsonl`: result file
- `results/results/vits_native.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_210046Z_runtime-ogec_5ffccd8`
