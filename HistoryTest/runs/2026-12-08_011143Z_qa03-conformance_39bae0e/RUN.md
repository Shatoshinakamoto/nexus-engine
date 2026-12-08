# 2026-12-08_011143Z_qa03-conformance_39bae0e — UNX-QA-03 conformance: every suite live (chat, FIM, embeddings, TTS, image)

- **Date (UTC) / duration:** 2026-12-08T01:11:43Z / 33.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 39bae0e17a4e2df00ca96c2674d0be2454bbb6b3 / not recorded
- **Area / components under test:** qa03-conformance (integration test)
- **Machine:** cloud container

## What was tested and why

All 15 conformance suites against one nexus-runtime: qwen-0.5b (Qwen2.5-0.5B-Instruct Q8_0), minilm (all-MiniLM-L6-v2), qwen-coder-0.5b (Qwen2.5-Coder-0.5B-Instruct Q8_0) for fill-in-middle, vits (VITS LJSpeech) for text-to-speech, sd21-base (SD 2.1 base, 256x256, 4 steps, seed 7) for text-to-image; safety classifiers under safety/

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 33.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `39bae0e17a4e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_011143Z_qa03-conformance_39bae0e`
