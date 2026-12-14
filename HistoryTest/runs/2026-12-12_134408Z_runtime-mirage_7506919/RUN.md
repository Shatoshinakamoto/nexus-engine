# 2026-12-12_134408Z_runtime-mirage_7506919 — Mirage official adapter: vendor telemetry off in child processes

- **Date (UTC) / duration:** 2026-12-12T13:44:08Z / 0.6 s
- **Requested by / task or thread:** Mirage vision thread
- **Commit / branch / PR:** 75069194e8614a4c9999e32e0794dfc667af563c (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-mirage (unit test)
- **Machine:** cloud container

## What was tested and why

PC pass found cactus-compute sends usage telemetry by default. Checks the adapter now sets CACTUS_TELEMETRY=0, DO_NOT_TRACK=1 and removes CACTUS_TELEMETRY_URL on its child commands, plus the existing adapter tests.

## How it was run

cargo test --release -p nexus-runtime --lib vision_mirage_official

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 0.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release -p nexus-runtime --lib vision_mirage_official

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_134408Z_runtime-mirage_7506919`
