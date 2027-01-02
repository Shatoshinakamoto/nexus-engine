# 2026-12-26_143421Z_share_5231bc4 — A newer version of an installed item on a real runtime (CSH-47)

- **Date (UTC) / duration:** 2026-12-26T14:34:21Z / 4.8 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** 5231bc4f6e2bd2c4554a82cc3466526f9d3eea45 / claude/project-thread-1v2ag8
- **Area / components under test:** share (e2e test)
- **Machine:** cloud container

## What was tested and why

scripts/real/csh_update_check.sh

## How it was run

Optimised programs from this commit, loopback only.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

See the log; every check has its own line.

passed 35, failed 0, skipped 0 (packages); exit code 0; duration 4.8 s.

## Failures and analysis

None hidden: the run is marked fail when a step fails.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

docs/commands/csh-update-check.md

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_143421Z_share_5231bc4`
