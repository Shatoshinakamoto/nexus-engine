# 2026-11-28_163428Z_runtime-batched-forward_7b864ac — cargo test nexus-runtime (batched forward wired in)

- **Date (UTC) / duration:** 2026-11-28T16:34:28Z / 134.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7b864acf1fc2b1aff43480f0c1706b2d6737caab (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-batched-forward (unit test)
- **Machine:** cloud container

## What was tested and why

Whole nexus-runtime test suite with the batched weight pass used by prefill, speculation and the batching scheduler

## How it was run

cargo test --release -p nexus-runtime

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 646, failed 0, skipped 4 (tests); exit code 0; duration 134.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release -p nexus-runtime

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_163428Z_runtime-batched-forward_7b864ac`
