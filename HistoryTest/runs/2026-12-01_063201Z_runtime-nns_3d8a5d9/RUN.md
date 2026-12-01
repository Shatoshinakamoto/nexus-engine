# 2026-12-01_063201Z_runtime-nns_3d8a5d9 — NNS synthetic suites on the second merge head of PR #393

- **Date (UTC) / duration:** 2026-12-01T06:32:01Z / 0.5 s
- **Requested by / task or thread:** NNS-2, NNS-6 auto-load, NNS-1e
- **Commit / branch / PR:** 3d8a5d982bcb0fc980d09f61500b654642ae806b / not recorded
- **Area / components under test:** runtime-nns (unit test)
- **Machine:** cloud container

## What was tested and why

Re-run after merging main (docs-only changes) before merging PR #393.

## How it was run

cargo test --release -p nexus-runtime --test nns_moe --test nns_nxn --test nns_recover

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 10, failed 0, skipped 0 (tests); exit code 0; duration 0.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3d8a5d982bcb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_063201Z_runtime-nns_3d8a5d9`
