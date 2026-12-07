# 2026-12-07_224122Z_runtime-direct-identity_3ba26a2 — runtime-direct-identity

- **Date (UTC) / duration:** 2026-12-07T22:41:22Z / 0.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3ba26a2a68b14c607b581a9c204fb8655b336b93 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-direct-identity (unit test)
- **Machine:** cloud container

## What was tested and why

NFL-6 direct model identity: cached sha256 by size+mtime, set identity, verify-on-load pins, poisoned cache ignored by verify

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3ba26a2a68b1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_224122Z_runtime-direct-identity_3ba26a2`
