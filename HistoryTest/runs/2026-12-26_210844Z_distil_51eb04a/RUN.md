# 2026-12-26_210844Z_distil_51eb04a — nexus-distil, nexus-swarm and nexus-bench

- **Date (UTC) / duration:** 2026-12-26T21:08:44Z / 89.4 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** 51eb04a0a54317220805b241a53d4550036bfeb7 / not recorded
- **Area / components under test:** distil (unit test)
- **Machine:** cloud container

## What was tested and why

The records that travel between machines, their limits, and the commands for copied outboxes.

## How it was run

cargo test, debug profile

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 427, failed 0, skipped 0 (tests); exit code 0; duration 89.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `51eb04a0a543` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_210844Z_distil_51eb04a`
