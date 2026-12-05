# 2026-12-05_201643Z_licence_a6f8a7c — LIC-11 real licence texts and Hugging Face cards through licence-detect

- **Date (UTC) / duration:** 2026-12-05T20:16:43Z / 0.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a6f8a7ce005f6e71931ef023573b5d9e177a31d7 / not recorded
- **Area / components under test:** licence (integration test)
- **Machine:** cloud container

## What was tested and why

8 published licence texts (Meta llama-models LICENSE for 3.1/3.3/4, Qwen and Qwen Research LICENSE, Stability AI Community LICENSE.md from sd-turbo, DeepSeek LICENSE-MODEL, Mistral MRL-0.1) as project LICENSE files, and 3 real model cards using license: other + license_name (Qwen2.5-72B-Instruct, Qwen2.5-3B-Instruct, DeepSeek-V2-Lite)

## How it was run

downloaded 2026-12-05 to a scratch folder; nexus-runtime licence-detect --project DIR / licence-detect DIR

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

fetch the same files, then scripts in RUN.md command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_201643Z_licence_a6f8a7c`
