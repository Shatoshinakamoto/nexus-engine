# 2026-12-07_083114Z_drive-safeguards_956790c — DRV-10 integrity watch (re-run after the registry count fix)

- **Date (UTC) / duration:** 2026-12-07T08:31:14Z / 75.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 956790c2f4f9e326df4570b1a05f970f546063ed (plus uncommitted changes) / not recorded
- **Area / components under test:** drive-safeguards (unit test)
- **Machine:** cloud container

## What was tested and why

same as 082845Z: integrity_watch.rs, registry (24), desktop slice-run gate, storage/reports integrity, CLI smoke, claude-ui card

## How it was run

cargo test -p nexus-ollama --lib; cargo test -p nexus-runtime --lib --test integrity_watch_task --test storage_reports_route; CLI smoke script; claude-ui typecheck + npm test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 353, failed 0, skipped 0 (tests); exit code 0; duration 75.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_083114Z_drive-safeguards_956790c`
