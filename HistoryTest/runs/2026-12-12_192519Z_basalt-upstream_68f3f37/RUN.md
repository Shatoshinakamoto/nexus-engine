# 2026-12-12_192519Z_basalt-upstream_68f3f37 — Basalt upstream tool unit tests + live status

- **Date (UTC) / duration:** 2026-12-12T19:25:19Z / 2.7 s
- **Requested by / task or thread:** Plan Basalt speed optimizations
- **Commit / branch / PR:** 68f3f378dcac06410184aea44917de56c7e15b22 / not recorded
- **Area / components under test:** basalt-upstream (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests of scripts/upstream/basalt_upstream.py (local repo, no network) and a live status check against upstream main at the pin.

## How it was run

python3 -I -m unittest discover -s scripts/upstream -v; then basalt_upstream.py status

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (tests); exit code 1; duration 2.7 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

python3 -I -m unittest discover -s scripts/upstream -v

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_192519Z_basalt-upstream_68f3f37`
