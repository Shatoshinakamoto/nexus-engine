# 2026-12-01_150703Z_desktop-parity-merge_ed1e460 — Re-test after the second main merge (MPI-12 proxy streams, RCR-8)

- **Date (UTC) / duration:** 2026-12-01T15:07:03Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ed1e4605022ebf1d41f6260dbed4735d37e18c40 / not recorded
- **Area / components under test:** desktop-parity-merge (unit test)
- **Machine:** cloud container

## What was tested and why

Main changed the proxy inject stream timeout and added RCR-8 cube folding. Rebuilt the release services and re-ran this PR's runtime route tests.

## How it was run

cargo build --release -p nexus-runtime -p nexus-proxy --bins; cargo test --release -p nexus-runtime --test desktop_tasks_server

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

release build ok; desktop_tasks_server 1/1

passed 1, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Run the commands under How on this commit.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_150703Z_desktop-parity-merge_ed1e460`
