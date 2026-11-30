# 2026-11-30_073504Z_runtime-vision_2538e96 — NRT-1: nexus-runtime and nexus-ollama test suites (release) with the real Gemma 3 block-exactness test

- **Date (UTC) / duration:** 2026-11-30T07:35:04Z / 323.4 s
- **Requested by / task or thread:** Build full native NEXUS runtime
- **Commit / branch / PR:** 2538e9603fea81fa838edbc4b0412884afff5c74 / not recorded
- **Area / components under test:** runtime-vision (unit test)
- **Machine:** cloud container

## What was tested and why

Regression check of the vision change: every nexus-runtime and nexus-ollama test, plus vision_native.rs with NEXUS_REAL_VISION_MODEL set so the real Gemma 3 exactness test runs

## How it was run

cargo test --release -p nexus-runtime -p nexus-ollama on the 4 vCPU cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 886, failed 0, skipped 6 (tests); exit code 0; duration 323.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2538e9603fea` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_073504Z_runtime-vision_2538e96`
