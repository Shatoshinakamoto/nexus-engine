# 2026-12-01_150926Z_ogec-tts-pc_0224562 — OGEC-6 native Parler-tiny TTS f32/q8 vs Piper 1.8.0, CPU

- **Date (UTC) / duration:** 2026-12-01T15:09:26Z / 900.0 s
- **Requested by / task or thread:** OGEC-6 Piper comparison thread
- **Commit / branch / PR:** 02245627 / claude/project-thread-b2su6m
- **Area / components under test:** ogec-tts-pc (eval test)
- **Machine:** user PC (Windows)

## What was tested and why

OGEC-6: native NEXUS streaming TTS (Parler-TTS tiny v1, candle, CPU) at f32 and q8 decoder precision, compared with Piper 1.8.0 (en_US-ljspeech-medium, ONNX Runtime CPU) on the same 3 fixed sentences. Intelligibility of both engines scored with the same native Whisper tiny (ogec_wer / ogec_tts_stream) and speech::score_pair WER. Test machine: CPU AMD Ryzen 9 5900X 12-Core Processor (12 cores / 24 threads, 1 socket); RAM 95.9 GiB; OS Microsoft Windows 11 Pro 10.0.26300 (64-bit). CPU only, the GPU was not used.

## How it was run

Worktree of origin/claude/project-thread-b2su6m at 02245627 on the A: drive, CARGO_TARGET_DIR on A:. cargo build --release -p nexus-runtime --example ogec_tts_stream --example ogec_wer (3m10s). Models from scripts/real/fetch_models.py (parler-tts-tiny rev fe1bd939, whisper-tiny rev 169d4a43, piper-ljspeech-medium rev 613b6e5a); no licence opt-in needed. NEXUS: ogec_tts_stream parler whisper out 42 20:10:3,43:20:3 -- 3 sentences, once with OGEC_TTS_PRECISION=f32 and once with q8, alone on the machine (each run: whole clip, two streaming plans, one cancel run per sentence). Piper: venv with piper-tts==1.8.0; piper.exe --model ljspeech-medium.onnx --output_file sN.wav, sentence on stdin, wall time of the whole process (Python start + model load + synthesis + WAV write) measured cold then warm (artifacts/piper_time.ps1); Piper CLI writes at the end, so first audio = total. ogec_wer on the warm Piper WAVs. Supplementary: Piper in-process timing with the model loaded once, 3 repeats per sentence (artifacts/piper_inproc.py), to compare synthesis alone with NEXUS (which reports load_ms separately). CPU only, no GPU (candle Device::Cpu, Piper without --cuda).

The run was made elsewhere; its raw logs were copied in afterwards.

Collected from `test PC, A:\nexus-tests\ogec6` on 2026-12-01T15:16:14Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Full table: results/SUMMARY.md. NEXUS f32 (load 1.8 s): whole-clip total 12.2-17.1 s for ~3 s of audio (RTF 4.1-5.8); first audio with streaming 1.46-1.92 s (plan 20:10:3) and 2.5-3.5 s (43:20:3); streaming totals 14.9-20.6 s (RTF 5.0-7.0); stream-vs-whole SNR 33.8-38.9 dB. WER 0, 0, 0.375. NEXUS q8 (load 2.8 s): whole 6.5-11.7 s (RTF 2.5-4.3), first audio 0.93-1.00 s (20:10:3) and 1.59-1.95 s (43:20:3), streaming totals 9.6-21.7 s (RTF 3.5-8.0; the 21.7 s on sentence 1 plan 20:10:3 is an outlier), SNR 31.9-40.5 dB. WER 0 / 0-0.091 (Please->These on two runs) / 0.25. Piper CLI: cold 1.17-2.77 s, warm 1.61-1.85 s per sentence for ~3 s of audio (RTF 0.37-0.97), all including process start and model load; WER 0, 0, 0.25. Piper in-process: load 0.68 s once, then 67-142 ms per sentence (RTF 0.021-0.044). On this CPU NEXUS q8 synthesis is ~80-150x slower than Piper in-process and is not real time; NEXUS streaming first audio (~1 s q8) is close to Piper CLI end-to-end time (~1.6-1.9 s warm) but well behind Piper in-process (~0.08 s). Sentence 3 WER (0.25 for both engines, 0.375 for NEXUS f32) comes mostly from the scorer not normalising "nine thirty" vs "9.30"; the extra 0.125 for f32 is "Our"->"or".

passed not counted, failed not counted, skipped not counted; duration 900.0 s.

## Failures and analysis

No failures. Notes: Piper output length varies between runs (stochastic noise), so its cold and warm audio_s differ; the cold WAV was overwritten by the warm one and only the warm WAV was scored. The NEXUS q8 sentence-1 c20x10l3 total (21.7 s) is out of line with the other q8 runs (9.6-11.4 s); cause not investigated (single run, no repeat). WAVs and model weights are not archived (kept on the A: drive of the test PC outside this record).

## Verdict: pass

All runs completed with exit 0; measurements recorded as taken (this is a comparison, not a pass/fail gate).

## How to reproduce

See How; scripts in artifacts/. Same commit, models from fetch_models.py lock, same seed 42 and plans.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/artifacts/piper_inproc.py`: other evidence
- `artifacts/artifacts/piper_time.ps1`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/logs/cargo_build.log`: log of the run
- `logs/logs/nexus_f32.stderr.log`: log of the run
- `logs/logs/nexus_q8.stderr.log`: log of the run
- `logs/logs/piper_inproc.stderr.log`: log of the run
- `logs/logs/piper_wer.stderr.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results/SUMMARY.md`: result file
- `results/results/nexus_f32.jsonl`: result file
- `results/results/nexus_q8.jsonl`: result file
- `results/results/piper_inproc.jsonl`: result file
- `results/results/piper_times.jsonl`: result file
- `results/results/piper_wer.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_150926Z_ogec-tts-pc_0224562`
