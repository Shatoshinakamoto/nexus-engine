# 2026-12-01_004206Z_runtime_9248539 — nexus-runtime full test suite with train-lora --lr auto

- **Date (UTC) / duration:** 2026-12-01T00:42:06Z / 74.6 s
- **Requested by / task or thread:** Build full native NEXUS runtime (train-lora --lr auto)
- **Commit / branch / PR:** 924853978fe1ff55988e14798b7aab063b6c12f1 (plus uncommitted changes) / claude/project-thread-hn5ooy
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Whole nexus-runtime crate (lib, CLI, integration tests incl. lora_tune, lora_native, lora_deepseek, auto_tune) after wiring the per-model tuner into train-lora.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 779, failed 1, skipped 3 (tests); exit code 101; duration 74.6 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `924853978fe1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_004206Z_runtime_9248539`
