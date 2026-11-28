# 2026-11-28_141857Z_w1-runtime-integrity_9d2f42e — RR-W1 weight verification at load on a real compiled model

- **Date (UTC) / duration:** 2026-11-28T14:18:57Z / 3.8 s
- **Requested by / task or thread:** W1-runtime-real-run
- **Commit / branch / PR:** 9d2f42e8e4e446b97933db04da384b194ce4b0c3 / claude/project-thread-vkwi0g
- **Area / components under test:** w1-runtime-integrity (e2e test)
- **Machine:** cloud container

## What was tested and why

Flipped byte fails closed, NEXUS_VERIFY_WEIGHTS=0 skips, trailing bytes refused.

## How it was run

Compile SmolLM2 F16, corrupt copies.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped 0 (tests); exit code 0; duration 3.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I tests/real/runtime/test_integrity_real.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_141857Z_w1-runtime-integrity_9d2f42e`
