# 2026-12-06_104400Z_weightpack-delta_7cfd133 — NXWP --base delta: real SmolLM2-135M instruct vs base

- **Date (UTC) / duration:** 2026-12-06T10:44:00Z / 7.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7cfd1335e219381f131784f7f4e38cb132993bb0 / not recorded
- **Area / components under test:** weightpack-delta (integration test)
- **Machine:** cloud container

## What was tested and why

pack plain vs pack --base, restore with base, SHA-256 compare, refusals without/with wrong base

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 7.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7cfd1335e219` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_104400Z_weightpack-delta_7cfd133`
