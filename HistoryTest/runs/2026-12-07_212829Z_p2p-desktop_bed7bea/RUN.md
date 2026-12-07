# 2026-12-07_212829Z_p2p-desktop_bed7bea — Batch 2: Share compute card, bridge actions, --p2p sidecar staging

- **Date (UTC) / duration:** 2026-12-07T21:28:29Z / 9.0 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** bed7bead90c5af0b37fdbac5eb8e7146d096ddeb (plus uncommitted changes) / not recorded
- **Area / components under test:** p2p-desktop (unit test)
- **Machine:** cloud container

## What was tested and why

claude-ui ShareCompute + bridge actions (share-compute tests) and claude-rust p2p-sidecars staging tests

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 9.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `bed7bead90c5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_212829Z_p2p-desktop_bed7bea`
