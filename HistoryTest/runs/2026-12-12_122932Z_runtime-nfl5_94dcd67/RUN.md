# 2026-12-12_122932Z_runtime-nfl5_94dcd67 — NFL-5 extra folders and HF hub cache listing

- **Date (UTC) / duration:** 2026-12-12T12:29:32Z / 0.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 94dcd67b30672e309bf583f53261d6fe0474648a / not recorded
- **Area / components under test:** runtime-nfl5 (unit test)
- **Machine:** cloud container

## What was tested and why

direct_load unit tests incl. new hf_cache and extra-folder tests

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 0.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --lib direct_load

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_122932Z_runtime-nfl5_94dcd67`
