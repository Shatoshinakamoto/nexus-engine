# 2026-12-27_012602Z_distil_5d557c7 — nexus-distil, nexus-swarm and nexus-bench on the first joint merge

- **Date (UTC) / duration:** 2026-12-27T01:26:02Z / 144.3 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** 5d557c7e8c50325d9fabc88d813401f3ef60fc3b / not recorded
- **Area / components under test:** distil (unit test)
- **Machine:** cloud container

## What was tested and why

The training records that travel between machines, their limits, and the commands for copied outboxes, together with the first joint engine merge.

## How it was run

cargo test, debug profile

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 431, failed 0, skipped 0 (tests); exit code 0; duration 144.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5d557c7e8c50` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_012602Z_distil_5d557c7`
