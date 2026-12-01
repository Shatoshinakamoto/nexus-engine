# 2026-12-01_153125Z_desktop-e2e_98dbf75 — Cloud real-window click-through after the main merges and the test detail fixes

- **Date (UTC) / duration:** 2026-12-01T15:31:25Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 98dbf75cdf92aac877d477c504e87a859255ef72 / not recorded
- **Area / components under test:** desktop-e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

Final cloud click-through of PR #417 on the merged code (MPI-12, RCR-8 from main) with the corrected Studio and GPU detail captures. Code under test equals this commit; the binaries were built from 90c2060, which differs only in the test script.

## How it was run

Rebuilt nexus-runtime, nexus-proxy, peer_updates (release), claude-ui and claude-rust (debug); run as the non-root e2e user under Xvfb: node tests/e2e/tauri-native-clickthrough.mjs --model qwen2.5-0.5b-instruct-q8_0.gguf --lora smollm2-135m-lora-gsm8k --lora-base smollm2-135m-base --audio-models <models>

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

15 passed, 0 failed. Speech now records parler-tts-tiny-v1 (2 s of audio); music musicgen-small (8 s). GPU: only a software adapter in the cloud, so the benchmark is skipped as designed.

passed 15, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

See How.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/summary.txt`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/tap.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_153125Z_desktop-e2e_98dbf75`
