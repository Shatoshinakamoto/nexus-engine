# 2026-11-30_091058Z_runtime-training_175d9fa — NRT-9 full suite: nexus-runtime and nexus-ollama after native training

- **Date (UTC) / duration:** 2026-11-30T09:10:58Z / 880.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 175d9fa1644961fa0bc523befb7665eccc157aec / not recorded
- **Area / components under test:** runtime-training (unit test)
- **Machine:** cloud container

## What was tested and why

Regression check of both crates after adding the LoRA trainer and the engine adapter overlay (linear / linear_batch changed), real gated tests included (vision, embeddings, training)

## How it was run

cargo test --release -p nexus-runtime -p nexus-ollama with real-model env vars

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 954, failed 0, skipped 6 (tests); exit code 0; duration 880.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `175d9fa16449` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_091058Z_runtime-training_175d9fa`
