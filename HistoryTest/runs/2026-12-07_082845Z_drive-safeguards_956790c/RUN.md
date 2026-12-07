# 2026-12-07_082845Z_drive-safeguards_956790c — DRV-10 integrity watch: ledger, desktop slice-run gate, CLI, drive-health card

- **Date (UTC) / duration:** 2026-12-07T08:28:45Z / 135.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 956790c2f4f9e326df4570b1a05f970f546063ed (plus uncommitted changes) / not recorded
- **Area / components under test:** drive-safeguards (unit test)
- **Machine:** cloud container

## What was tested and why

integrity_watch.rs (baseline/fresh/unchanged/modified/changed, ledger round trip, bad ledgers, non-files, stop), registry switch storage_integrity_watch (24 entries), desktop slice-run gate end to end (baseline then a silent change stops the run), storage/reports integrity (file names only), CLI integrity-check smoke, claude-ui card (typecheck + full suite)

## How it was run

cargo test -p nexus-ollama --lib; cargo test -p nexus-runtime --lib --test integrity_watch_task --test storage_reports_route; CLI smoke script; claude-ui typecheck + npm test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1120, failed 1, skipped 4 (tests); exit code 101; duration 135.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `956790c2f4f9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/drv10_cli_smoke.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_082845Z_drive-safeguards_956790c`
