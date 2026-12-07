# 2026-12-07_221127Z_fourth-mode-swarm-sweeps_4fd803b — Fourth mode Domains I-II + sweep routes + grid rows: 65 contract tests (evidence run)

- **Date (UTC) / duration:** 2026-12-07T22:11:27Z / 0.1 s
- **Requested by / task or thread:** thread: Build fourth-mode slice swarms and sweeps
- **Commit / branch / PR:** 4fd803b604b4fa69d399b530c4722b895e117118 / not recorded
- **Area / components under test:** fourth-mode-swarm-sweeps (unit test)
- **Machine:** cloud container

## What was tested and why

Contract tests for the new opt-in fourth-mode modules (fourth_mode_core, fourth_mode_sweep_engine, fourth_mode_grid, fourth_mode_api): CAP-002..080 core and sweep rows, CAP-521..526 slice/sweep/carve routes over loopback HTTP with a management token, grid rows CAP-561..860 and CAP-861..977. Each test names its CAP ids on its first doc line.

## How it was run

cargo test in the Linux cloud container (debug profile), single test thread, plus the nexus-runtime lib tests filtered to sweep/fourth/management to catch regressions from the server.rs route and guard changes.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 101; duration 0.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

cargo test -p nexus-runtime --test fourth_mode_swarm_sweep_caps -- --test-threads=1

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_221127Z_fourth-mode-swarm-sweeps_4fd803b`
