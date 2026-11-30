# 2026-11-30_074316Z_runtime-vision_0392f52 — NRT-1 after merging main (#334, #335): nexus-runtime and nexus-ollama suites

- **Date (UTC) / duration:** 2026-11-30T07:43:16Z / 124.5 s
- **Requested by / task or thread:** Build full native NEXUS runtime
- **Commit / branch / PR:** 0392f52cffb19ce16016941e76fe7ef3a5552d56 / not recorded
- **Area / components under test:** runtime-vision (unit test)
- **Machine:** cloud container

## What was tested and why

Regression check of PR 336 after merging main

## How it was run

cargo test --release -p nexus-runtime -p nexus-ollama

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 901, failed 0, skipped 6 (tests); exit code 0; duration 124.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0392f52cffb1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_074316Z_runtime-vision_0392f52`
