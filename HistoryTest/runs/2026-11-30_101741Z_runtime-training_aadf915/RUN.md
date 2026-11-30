# 2026-11-30_101741Z_runtime-training_aadf915 — NRT-10 full suite: nexus-runtime and nexus-ollama after slice-swept training

- **Date (UTC) / duration:** 2026-11-30T10:17:41Z / 385.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** aadf915c0859025db57004fc195af64cecde7d53 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-training (unit test)
- **Machine:** cloud container

## What was tested and why

Regression check of both crates after the trainer refactor (resident and swept modes) and the train-lora budget flags, real gated tests included

## How it was run

cargo test --release -p nexus-runtime -p nexus-ollama with real-model env vars

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 837, failed 0, skipped 3 (tests); exit code -15; duration 385.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code -15.

## How to reproduce

Check out commit `aadf915c0859` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_101741Z_runtime-training_aadf915`
