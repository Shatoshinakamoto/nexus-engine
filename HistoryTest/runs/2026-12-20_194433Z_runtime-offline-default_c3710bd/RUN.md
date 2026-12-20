# 2026-12-20_194433Z_runtime-offline-default_c3710bd — Offline Mode ships on by default (owner decision)

- **Date (UTC) / duration:** 2026-12-20T19:44:33Z / 224.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c3710bd1ae9cf89f86bc3795483fff4e62e17ea8 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-offline-default (unit test)
- **Machine:** cloud container

## What was tested and why

backend_protocol unit tests incl. offline_mode_ships_on_by_default

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 7, failed 0, skipped 0 (tests); exit code 0; duration 224.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c3710bd1ae9c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_194433Z_runtime-offline-default_c3710bd`
