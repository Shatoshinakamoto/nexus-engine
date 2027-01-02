# 2026-12-26_213750Z_runtime-nxdb-merged_729d186 — Affected tests after merging the newest main into the NXDB branch

- **Date (UTC) / duration:** 2026-12-26T21:37:50Z / 413.7 s
- **Requested by / task or thread:** Build NXDB and embodied AI databases
- **Commit / branch / PR:** 729d186877dc2443e557f81389d5137c34c25c4f / 603
- **Area / components under test:** runtime-nxdb-merged (integration test)
- **Machine:** cloud container

## What was tested and why

All nexus-embodb tests plus the runtime library tests and the prefix-file, compressed-cache and NXDB HTTP test files, after main gained #611 and #612.

## How it was run

Debug build without debug info; test output on a memory drive.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 92, failed 0, skipped 0 (tests); exit code 101; duration 413.7 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `729d186877dc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_213750Z_runtime-nxdb-merged_729d186`
