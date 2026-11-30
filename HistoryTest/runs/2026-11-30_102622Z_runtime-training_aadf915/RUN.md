# 2026-11-30_102622Z_runtime-training_aadf915 — NRT-10 full suite: nexus-runtime and nexus-ollama after slice-swept training and BF16 export

- **Date (UTC) / duration:** 2026-11-30T10:26:22Z / 836.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** aadf915c0859025db57004fc195af64cecde7d53 / not recorded
- **Area / components under test:** runtime-training (unit test)
- **Machine:** cloud container

## What was tested and why

Regression check of both crates after the trainer refactor (resident and swept modes), the train-lora budget flags and the BF16 default export, real gated tests included

## How it was run

cargo test --release -p nexus-runtime -p nexus-ollama with real-model env vars

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 960, failed 0, skipped 6 (tests); exit code 0; duration 836.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_102622Z_runtime-training_aadf915`
