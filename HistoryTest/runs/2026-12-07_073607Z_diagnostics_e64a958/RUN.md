# 2026-12-07_073607Z_diagnostics_e64a958 — DIAG-1/DIAG-4 local diagnostics log and routes: unit, route and regression tests

- **Date (UTC) / duration:** 2026-12-07T07:36:07Z / 84.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e64a958aef81dd86a23aaa2c94d9370d23f48665 (plus uncommitted changes) / not recorded
- **Area / components under test:** diagnostics (unit test)
- **Machine:** cloud container

## What was tested and why

New diagnostics_store.rs (bounded opt-in log of generation numbers, model as hash pseudonym, JSONL next to the state file with compaction, delete-all), switch diagnostics_local_log (off, registry 23), management routes GET /v1/nexus/diagnostics, POST /export, POST /delete; record hook after the 4 non-streaming generation routes. Tests: 4 unit (pseudonym, bounds, file round trip with hostile lines, clean records), 1 route test (off by default, numbers only, 401/403 on all three routes, export redaction, delete), plus nexus-runtime lib regression.

## How it was run

cargo test -p nexus-runtime --lib; cargo test -p nexus-runtime --test diagnostics_routes

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 964, failed 0, skipped 4 (tests); exit code 0; duration 84.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e64a958aef81` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_073607Z_diagnostics_e64a958`
