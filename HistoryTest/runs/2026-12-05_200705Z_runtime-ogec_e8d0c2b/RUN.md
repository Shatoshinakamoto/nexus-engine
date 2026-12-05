# 2026-12-05_200705Z_runtime-ogec_e8d0c2b — OGEC-13: full nexus-runtime suite, no fail-fast

- **Date (UTC) / duration:** 2026-12-05T20:07:05Z / 648.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e8d0c2be287c76c69a8ec02551b1d9362b799c7f (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-ogec (other test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1197, failed 3, skipped 8 (tests); exit code 101; duration 648.2 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `e8d0c2be287c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_200705Z_runtime-ogec_e8d0c2b`
